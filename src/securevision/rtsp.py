"""Read-only RTSP health probe transport (Phase 04, offline).

Implements the existing ``Transport`` interface (``connection.py``). The probe speaks the smallest RTSP
subset needed to ask a camera "are you there, do you want credentials, and do you advertise a video stream?":

  1. TCP connect.
  2. ``OPTIONS``  -- the camera must answer and offer DESCRIBE (a 401 here is tolerated; some cameras require auth).
  3. ``DESCRIBE`` without credentials.
       * 200 -> no authentication is required; no credential is ever sent.
       * 401 with a Basic challenge AND ``allow_basic_auth`` -> DESCRIBE again with one Authorization header.
       * 401 with any other challenge (Digest, ...) or Basic not allowed -> UNSUPPORTED. No credential is sent.
  4. The SDP body must start with ``v=0`` and contain an ``m=video`` section.

What this deliberately does NOT do:
  * No Digest authentication (needs explicit owner approval; see DECISION_LOG D-044).
  * No SETUP, PLAY or TEARDOWN: no RTP/RTCP, no media is requested, received or decoded. No session is created
    on the camera, so there is nothing to tear down.
  * No retries. The connection manager retries TCP connect only; authentication failures are final.
  * No credentials in the URL, in logs or in exceptions. The Authorization header is built, sent and dropped.

The best result of this probe is therefore ``rtsp_capable`` (``Stage.RTSP_CAPABLE``): the camera answered RTSP,
accepted (or did not need) the credentials, and its SDP advertises a video track. That is NOT "operational".
``OPERATIONAL`` is reserved for a future implementation that performs SETUP/PLAY and receives frames; this
module never returns ``Stage.OK`` from ``verify_stream``.

Hardening: every read is bounded by one monotonic deadline; header block, header count and body are size
capped; the response must be strict ``RTSP/1.0`` with CRLF line endings and a ``CSeq`` that echoes the request.
Only fixed reason codes and exception class names are logged. Server text is never logged.

Limitation (stated honestly): HTTP-style Basic sends the password Base64-encoded, not encrypted, over plain
RTSP. It is off by default and only intended for an isolated, private camera VLAN.
"""

from __future__ import annotations

import base64
import ipaddress
import logging
import re
import socket
import time
from dataclasses import dataclass, field
from typing import Callable

from .connection import Address, Stage, StageOutcome, TcpReachabilityTransport
from .credentials import Credential

log = logging.getLogger("securevision.rtsp")

MAX_HEAD_BYTES = 8192
MAX_HEADER_LINES = 64
MAX_BODY_BYTES = 16384
MAX_HEADER_VALUE = 2048
USER_AGENT = "SecureVision-HealthProbe/0.4"

_STATUS_RE = re.compile(r"^RTSP/1\.0 ([1-5][0-9]{2})(?: ([\x20-\x7e]{0,128}))?$")
_HEADER_RE = re.compile(r"^([!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}):[ \t]*([\x20-\x7e\t]{0," + str(MAX_HEADER_VALUE) + r"})$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


class RtspProtocolError(Exception):
    """The peer's bytes were not acceptable RTSP. The message is a fixed reason code, never peer data."""


@dataclass(frozen=True)
class RtspResponse:
    status: int
    reason: str
    headers: dict[str, list[str]] = field(default_factory=dict)
    body: bytes = b""

    def header(self, name: str) -> str | None:
        values = self.headers.get(name.lower())
        return values[0] if values else None


# ---------------------------------------------------------------------------------------------- pure helpers
def build_url(address: Address, port: int, stream_path: str) -> str:
    """``rtsp://host:port/path``. Never carries credentials. IPv6 literals are bracketed."""
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError("invalid port")
    if not isinstance(stream_path, str) or not stream_path.startswith("/") or _CONTROL_RE.search(stream_path) or " " in stream_path:
        raise ValueError("invalid stream path")
    host = f"[{address}]" if isinstance(address, ipaddress.IPv6Address) else str(address)
    return f"rtsp://{host}:{port}{stream_path}"


def build_request(method: str, url: str, cseq: int, extra: dict[str, str] | None = None) -> bytes:
    lines = [f"{method} {url} RTSP/1.0", f"CSeq: {cseq}", f"User-Agent: {USER_AGENT}"]
    for name, value in (extra or {}).items():
        if _CONTROL_RE.search(name) or _CONTROL_RE.search(value):
            raise ValueError("control character in header")
        lines.append(f"{name}: {value}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")


def basic_authorization(credential: Credential) -> str:
    """``Basic <base64(user:password)>``. Refuses values that could break the header or the user:password split."""
    user, password = credential.username, credential.password
    if not user or ":" in user or _CONTROL_RE.search(user) or _CONTROL_RE.search(password):
        raise ValueError("credential not usable for Basic authentication")
    return "Basic " + base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")


def parse_response_head(head: bytes) -> RtspResponse:
    """Parse a status line and headers (no body). Strict: anything unexpected raises RtspProtocolError."""
    if len(head) > MAX_HEAD_BYTES:
        raise RtspProtocolError("head_too_large")
    try:
        text = head.decode("ascii")
    except UnicodeDecodeError:
        raise RtspProtocolError("non_ascii") from None
    lines = text.split("\r\n")
    if any("\n" in line or "\r" in line for line in lines):
        raise RtspProtocolError("bare_line_ending")
    status = _STATUS_RE.match(lines[0])
    if status is None:
        raise RtspProtocolError("bad_status_line")
    headers: dict[str, list[str]] = {}
    count = 0
    for line in lines[1:]:
        if line == "":
            continue
        count += 1
        if count > MAX_HEADER_LINES:
            raise RtspProtocolError("too_many_headers")
        match = _HEADER_RE.match(line)  # a leading space (obsolete folding) fails the name pattern
        if match is None:
            raise RtspProtocolError("bad_header_line")
        headers.setdefault(match.group(1).lower(), []).append(match.group(2).strip())
    return RtspResponse(int(status.group(1)), status.group(2) or "", headers)


def content_length(response: RtspResponse) -> int:
    values = response.headers.get("content-length", [])
    if not values:
        return 0
    if len(set(values)) != 1 or not re.fullmatch(r"[0-9]{1,6}", values[0]):
        raise RtspProtocolError("bad_content_length")
    length = int(values[0])
    if length > MAX_BODY_BYTES:
        raise RtspProtocolError("body_too_large")
    return length


def check_cseq(response: RtspResponse, expected: int) -> None:
    values = response.headers.get("cseq", [])
    if len(values) != 1 or values[0] != str(expected):
        raise RtspProtocolError("cseq_mismatch")


def offers_method(response: RtspResponse, method: str) -> bool:
    public = ",".join(response.headers.get("public", []))
    return method.upper() in {part.strip().upper() for part in public.split(",")}


def challenge_schemes(response: RtspResponse) -> set[str]:
    schemes: set[str] = set()
    for value in response.headers.get("www-authenticate", []):
        parts = value.split(None, 1)
        if parts:
            schemes.add(parts[0].lower())
    return schemes


def sdp_has_video(response: RtspResponse) -> bool:
    ctype = (response.header("content-type") or "").split(";")[0].strip().lower()
    if ctype != "application/sdp":
        return False
    try:
        lines = response.body.decode("utf-8").replace("\r\n", "\n").split("\n")
    except UnicodeDecodeError:
        return False
    return bool(lines) and lines[0].strip() == "v=0" and any(line.startswith("m=video ") for line in lines)


# ---------------------------------------------------------------------------------------------- connection I/O
class _Exchange:
    """One TCP connection, one request in flight at a time, one monotonic deadline for everything."""

    def __init__(self, sock: socket.socket, deadline: float, clock: Callable[[], float]) -> None:
        self._sock = sock
        self._deadline = deadline
        self._clock = clock
        self._cseq = 0
        self._buffer = b""

    def _remaining(self) -> float:
        left = self._deadline - self._clock()
        if left <= 0:
            raise TimeoutError("deadline")
        return left

    def _recv(self) -> bytes:
        self._sock.settimeout(self._remaining())
        chunk = self._sock.recv(4096)
        if not chunk:
            raise RtspProtocolError("connection_closed")
        return chunk

    def request(self, method: str, url: str, extra: dict[str, str] | None = None) -> RtspResponse:
        self._cseq += 1
        cseq = self._cseq
        self._sock.settimeout(self._remaining())
        self._sock.sendall(build_request(method, url, cseq, extra))
        while b"\r\n\r\n" not in self._buffer:
            if len(self._buffer) > MAX_HEAD_BYTES:
                raise RtspProtocolError("head_too_large")
            self._buffer += self._recv()
        head, _, rest = self._buffer.partition(b"\r\n\r\n")
        self._buffer = rest
        response = parse_response_head(head)
        check_cseq(response, cseq)
        length = content_length(response)
        while len(self._buffer) < length:
            self._buffer += self._recv()
        body, self._buffer = self._buffer[:length], b""
        return RtspResponse(response.status, response.reason, response.headers, body)


@dataclass
class RtspProbeHandle:
    """Result of a successful authentication stage. Holds no socket and no credential."""

    has_video: bool
    authenticated: bool  # False when the camera did not ask for credentials
    closed: bool = False


class RtspTransport:
    """``Transport`` implementation: TCP check, then OPTIONS/DESCRIBE. See the module docstring."""

    def __init__(self, allow_basic_auth: bool = False, clock: Callable[[], float] = time.monotonic) -> None:
        self._allow_basic = bool(allow_basic_auth)
        self._clock = clock
        self._tcp = TcpReachabilityTransport()

    # Stage 1 is plain TCP connect, shared with the TCP-only transport.
    def tcp_check(self, address: Address, port: int, timeout_seconds: float) -> StageOutcome:
        return self._tcp.tcp_check(address, port, timeout_seconds)

    # Stage 2
    def rtsp_authenticate(self, address: Address, port: int, stream_path: str, timeout_seconds: float, credential: Credential) -> StageOutcome:
        deadline = self._clock() + max(0.05, timeout_seconds)
        sock: socket.socket | None = None
        try:
            url = build_url(address, port, stream_path)
            sock = socket.create_connection((str(address), port), timeout=max(0.05, timeout_seconds))
            exchange = _Exchange(sock, deadline, self._clock)
            return self._probe(exchange, url, credential)
        except (TimeoutError, socket.timeout):
            return StageOutcome(Stage.TIMEOUT)
        except ConnectionRefusedError:
            return StageOutcome(Stage.UNREACHABLE)
        except RtspProtocolError as exc:
            log.warning("rtsp probe rejected peer response: reason=%s", exc)
            return StageOutcome(Stage.ERROR)
        except (OSError, ValueError) as exc:
            log.warning("rtsp probe failed: %s", type(exc).__name__)
            return StageOutcome(Stage.ERROR)
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    def _probe(self, exchange: _Exchange, url: str, credential: Credential) -> StageOutcome:
        options = exchange.request("OPTIONS", url)
        if options.status == 200:
            if not offers_method(options, "DESCRIBE"):
                return StageOutcome(Stage.ERROR)
        elif options.status != 401:  # some cameras demand authentication even for OPTIONS
            return StageOutcome(Stage.ERROR)

        describe = exchange.request("DESCRIBE", url, {"Accept": "application/sdp"})
        authenticated = False
        if describe.status == 401:
            schemes = challenge_schemes(describe)
            if "basic" not in schemes or not self._allow_basic:
                return StageOutcome(Stage.UNSUPPORTED)  # nothing was sent: Digest is not implemented, Basic is opt-in
            describe = exchange.request(
                "DESCRIBE", url, {"Accept": "application/sdp", "Authorization": basic_authorization(credential)}
            )
            if describe.status in (401, 403):
                return StageOutcome(Stage.AUTH_FAILED)  # final: never retried
            authenticated = True
        if describe.status in (404, 454):
            return StageOutcome(Stage.STREAM_UNAVAILABLE)
        if describe.status != 200:
            return StageOutcome(Stage.ERROR)
        return StageOutcome(Stage.OK, handle=RtspProbeHandle(has_video=sdp_has_video(describe), authenticated=authenticated))

    # Stage 3: the SDP returned by DESCRIBE must advertise a video track. No media is requested, so the best
    # answer is RTSP_CAPABLE, never OK (which would mean a verified stream).
    def verify_stream(self, handle: object, timeout_seconds: float) -> StageOutcome:
        if not isinstance(handle, RtspProbeHandle) or handle.closed:
            return StageOutcome(Stage.ERROR)
        return StageOutcome(Stage.RTSP_CAPABLE if handle.has_video else Stage.STREAM_UNAVAILABLE)

    def close(self, handle: object) -> None:
        if isinstance(handle, RtspProbeHandle):
            handle.closed = True  # the socket was already closed when the probe finished
