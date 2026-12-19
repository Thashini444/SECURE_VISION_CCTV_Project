"""Read-only RTSP health probe transport (offline; Phase 04 OPTIONS/DESCRIBE, Phase 05 SETUP/PLAY/frame check).

Implements the existing ``Transport`` interface (``connection.py``). The probe speaks the smallest RTSP
subset needed to ask a camera "are you there, do you want credentials, do you advertise video, and does it
actually send a video frame?":

  1. TCP connect.
  2. ``OPTIONS``  -- the camera must answer and offer DESCRIBE (a 401 here is tolerated; some cameras require auth).
  3. ``DESCRIBE`` without credentials.
       * 200 -> no authentication is required; no credential is ever sent.
       * 401 with a Basic challenge AND ``allow_basic_auth`` -> DESCRIBE again with one Authorization header.
       * 401 with any other challenge (Digest, ...) or Basic not allowed -> UNSUPPORTED. No credential is sent.
  4. The SDP body must start with ``v=0`` and contain an ``m=video`` section.
  5. Only with ``verify_media`` (default off) and an H.264 track: ``SETUP`` (RTP over the RTSP TCP connection,
     interleaved channels 0-1, so no UDP socket is opened), ``PLAY``, read RTP until one complete, structurally
     valid video frame arrives, then ``TEARDOWN`` and close.

Results (``verify_stream``):
  * ``Stage.OK``           -- one valid frame was received (see below). The ONLY way to become OPERATIONAL.
  * ``Stage.RTSP_CAPABLE`` -- SDP advertises video but no frame was verified: media verification is off, the codec
                              is not H.264, SETUP is unsupported, or SETUP needs credentials that were not sent.
  * ``Stage.AUTH_FAILED``  -- credentials were rejected on SETUP/PLAY. Final, never retried.
  * ``Stage.TIMEOUT`` / ``ERROR`` / ``STREAM_UNAVAILABLE`` -- no frame, malformed RTP, disconnect, bad responses.

What a "valid video frame" is (and is not): a complete H.264 access unit (RFC 6184 single NAL, STAP-A or FU-A)
containing a coded slice (NAL type 1 or 5), delimited by the RTP marker bit, with the expected payload type, one
SSRC, one timestamp, contiguous sequence numbers and well-formed NAL headers. It is validated structurally. The
standard library has no video decoder, so **pixels are never decoded, stored or shown**.

What this deliberately does NOT do:
  * No Digest authentication (needs explicit owner approval; see DECISION_LOG D-044).
  * No UDP transport, no RTCP processing, no recording, no keeping of frame data (bytes are discarded).
  * No retries. The connection manager retries TCP connect only; authentication failures are final.
  * No credentials in the URL, in logs or in exceptions. The Authorization header is built, sent and dropped
    (the handle keeps it only until the probe ends, and never prints it).
  * No redirect to another host: an absolute ``a=control`` URL must point at the same ``host:port`` or is refused.

Hardening: every read is bounded by one monotonic deadline; header block, header count, body, interleaved frame
skipping, packets examined and frame size are all capped; the response must be strict ``RTSP/1.0`` with CRLF
line endings and a ``CSeq`` that echoes the request. Only fixed reason codes and exception class names are logged.
Server text is never logged.

Limitation (stated honestly): HTTP-style Basic sends the password Base64-encoded, not encrypted, over plain
RTSP. It is off by default and only intended for an isolated, private camera VLAN. Verified against the fake
camera only; never run against real hardware.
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
MAX_SKIPPED_INTERLEAVED_BYTES = 1 << 20  # media discarded while waiting for a control response
MAX_RTP_PACKETS = 2000                    # packets examined before giving up on finding a frame
MAX_FRAME_BYTES = 2 << 20
H264_CLOCK_RATE = "90000"
USER_AGENT = "SecureVision-HealthProbe/0.4"

_STATUS_RE = re.compile(r"^RTSP/1\.0 ([1-5][0-9]{2})(?: ([\x20-\x7e]{0,128}))?$")
_HEADER_RE = re.compile(r"^([!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}):[ \t]*([\x20-\x7e\t]{0," + str(MAX_HEADER_VALUE) + r"})$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_SAFE_CONTROL_RE = re.compile(r"^[A-Za-z0-9._~!$&'()*+,;=:/-]{1,128}$")
_SESSION_RE = re.compile(r"^[A-Za-z0-9_.$-]{1,64}$")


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


# ---------------------------------------------------------------------------------------------- SDP track
@dataclass(frozen=True)
class VideoTrack:
    payload_type: int
    codec: str  # upper case, e.g. "H264", or "" when no rtpmap was given
    control: str | None


def parse_video_track(response: RtspResponse) -> VideoTrack | None:
    """First ``m=video`` section of an SDP body: payload type, codec (from rtpmap) and control attribute."""
    try:
        lines = response.body.decode("utf-8").replace("\r\n", "\n").split("\n")
    except UnicodeDecodeError:
        return None
    in_video = False
    payload_type: int | None = None
    codec = ""
    control: str | None = None
    for line in lines:
        if line.startswith("m="):
            if in_video:
                break
            parts = line[2:].split()
            if len(parts) >= 4 and parts[0] == "video" and parts[2] == "RTP/AVP" and parts[3].isdigit() and int(parts[3]) <= 127:
                in_video, payload_type = True, int(parts[3])
            continue
        if not in_video:
            continue
        if line.startswith("a=rtpmap:") and payload_type is not None:
            pt, _, encoding = line[len("a=rtpmap:"):].partition(" ")
            if pt == str(payload_type):
                name, _, rate = encoding.strip().partition("/")
                codec = name.upper() if rate.split("/")[0] == H264_CLOCK_RATE or name.upper() != "H264" else ""
        elif line.startswith("a=control:"):
            control = line[len("a=control:"):].strip()
    if not in_video or payload_type is None:
        return None
    return VideoTrack(payload_type, codec, control)


def resolve_control(base_url: str, control: str | None) -> str:
    """URL for SETUP. Relative controls extend ``base_url``; an absolute control must be on the SAME host:port.

    Raises ValueError for anything else, so a camera cannot steer the probe to another host or path tricks."""
    if control is None or control == "*":
        return base_url
    prefix = "/".join(base_url.split("/", 3)[:3])  # rtsp://host:port
    if control.lower().startswith("rtsp://"):
        if not (control == prefix or control.startswith(prefix + "/")) or len(control) > 256 or _CONTROL_RE.search(control) or " " in control:
            raise ValueError("control points elsewhere")
        tail = control[len(prefix):]
        if any(token in tail for token in ("?", "#", "@", "..", "\\")):
            raise ValueError("unsafe control")
        return control
    if "://" in control or ".." in control or not _SAFE_CONTROL_RE.match(control):
        raise ValueError("unsafe control")
    if control.startswith("/"):
        return prefix + control
    return base_url.rstrip("/") + "/" + control


def parse_session(response: RtspResponse) -> str:
    value = response.header("session") or ""
    session = value.split(";", 1)[0].strip()
    if not _SESSION_RE.match(session):
        raise RtspProtocolError("bad_session")
    return session


def check_interleaved_transport(response: RtspResponse) -> None:
    value = (response.header("transport") or "").lower()
    parts = {part.strip() for part in value.split(";")}
    if "rtp/avp/tcp" not in parts or "interleaved=0-1" not in parts:
        raise RtspProtocolError("transport_mismatch")


# ---------------------------------------------------------------------------------------------- RTP / H.264
@dataclass(frozen=True)
class RtpPacket:
    marker: bool
    payload_type: int
    sequence: int
    timestamp: int
    ssrc: int
    payload: bytes


def parse_rtp(data: bytes) -> RtpPacket:
    """RFC 3550 fixed header, CSRC list, one optional extension, optional padding. Strict."""
    if len(data) < 12:
        raise RtspProtocolError("rtp_short")
    first, second = data[0], data[1]
    if first >> 6 != 2:
        raise RtspProtocolError("rtp_version")
    offset = 12 + 4 * (first & 0x0F)
    if len(data) < offset:
        raise RtspProtocolError("rtp_short")
    if first & 0x10:
        if len(data) < offset + 4:
            raise RtspProtocolError("rtp_short")
        offset += 4 + 4 * int.from_bytes(data[offset + 2:offset + 4], "big")
        if len(data) < offset:
            raise RtspProtocolError("rtp_short")
    end = len(data)
    if first & 0x20:
        pad = data[-1]
        if pad == 0 or pad > end - offset:
            raise RtspProtocolError("rtp_padding")
        end -= pad
    payload = data[offset:end]
    if not payload:
        raise RtspProtocolError("rtp_empty")
    return RtpPacket(
        marker=bool(second & 0x80), payload_type=second & 0x7F, sequence=int.from_bytes(data[2:4], "big"),
        timestamp=int.from_bytes(data[4:8], "big"), ssrc=int.from_bytes(data[8:12], "big"), payload=bytes(payload),
    )


class H264FrameVerifier:
    """Structural check that RTP packets form at least one complete H.264 frame. Pure and bounded.

    ``feed`` returns True when the packet that just arrived completes a frame containing a coded slice
    (NAL type 1 or 5). Any malformed input raises RtspProtocolError with a fixed reason code. Frame bytes are
    counted, never kept."""

    def __init__(self, payload_type: int) -> None:
        self._pt = payload_type
        self._expected_seq: int | None = None
        self._ssrc: int | None = None
        self._timestamp: int | None = None
        self._fu_type: int | None = None  # set while a fragmented NAL is open
        self._bytes = 0
        self._has_slice = False

    def _reset_frame(self) -> None:
        self._timestamp, self._fu_type, self._bytes, self._has_slice = None, None, 0, False

    def feed(self, packet: RtpPacket) -> bool:
        if packet.payload_type != self._pt:
            raise RtspProtocolError("rtp_payload_type")
        if self._ssrc is None:
            self._ssrc = packet.ssrc
        elif packet.ssrc != self._ssrc:
            raise RtspProtocolError("rtp_ssrc_changed")
        if self._expected_seq is not None and packet.sequence != self._expected_seq:
            raise RtspProtocolError("rtp_sequence_gap")
        self._expected_seq = (packet.sequence + 1) & 0xFFFF
        if self._timestamp is None:
            self._timestamp = packet.timestamp
        elif packet.timestamp != self._timestamp:
            raise RtspProtocolError("rtp_timestamp_before_marker")  # previous frame never completed
        self._bytes += len(packet.payload)
        if self._bytes > MAX_FRAME_BYTES:
            raise RtspProtocolError("frame_too_large")
        self._consume_payload(packet.payload)
        if not packet.marker:
            return False
        if self._fu_type is not None:
            raise RtspProtocolError("marker_inside_fragment")
        complete = self._has_slice
        self._reset_frame()  # a marker-ended access unit with only parameter sets or SEI is not a frame
        return complete

    def _note_nal(self, nal_type: int) -> None:
        if nal_type in (1, 5):
            self._has_slice = True

    def _consume_payload(self, payload: bytes) -> None:
        header = payload[0]
        if header & 0x80:
            raise RtspProtocolError("nal_forbidden_bit")
        kind = header & 0x1F
        if kind == 28:  # FU-A
            if len(payload) < 3:
                raise RtspProtocolError("fu_short")
            fu = payload[1]
            start, end, reserved, nal_type = bool(fu & 0x80), bool(fu & 0x40), bool(fu & 0x20), fu & 0x1F
            if reserved or (start and end) or nal_type in (0, 24, 28, 29, 30, 31) or nal_type > 23:
                raise RtspProtocolError("fu_header")
            if start:
                if self._fu_type is not None:
                    raise RtspProtocolError("fu_restart")
                self._fu_type = nal_type
            elif self._fu_type is None or self._fu_type != nal_type:
                raise RtspProtocolError("fu_without_start")
            if end:
                self._note_nal(nal_type)
                self._fu_type = None
        elif 1 <= kind <= 23:
            if self._fu_type is not None:
                raise RtspProtocolError("nal_inside_fragment")
            self._note_nal(kind)
        elif kind == 24:  # STAP-A
            if self._fu_type is not None:
                raise RtspProtocolError("nal_inside_fragment")
            position, count = 1, 0
            while position < len(payload):
                if position + 2 > len(payload):
                    raise RtspProtocolError("stap_short")
                size = int.from_bytes(payload[position:position + 2], "big")
                position += 2
                if size == 0 or position + size > len(payload):
                    raise RtspProtocolError("stap_size")
                nal = payload[position]
                if nal & 0x80 or not (1 <= (nal & 0x1F) <= 23):
                    raise RtspProtocolError("stap_nal")
                self._note_nal(nal & 0x1F)
                position += size
                count += 1
            if count == 0:
                raise RtspProtocolError("stap_empty")
        else:
            raise RtspProtocolError("nal_unsupported")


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

    def set_deadline(self, deadline: float) -> None:
        self._deadline = deadline

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass

    def _recv(self) -> bytes:
        self._sock.settimeout(self._remaining())
        chunk = self._sock.recv(65536)
        if not chunk:
            raise RtspProtocolError("connection_closed")
        return chunk

    def _need(self, count: int) -> None:
        while len(self._buffer) < count:
            self._buffer += self._recv()

    def _skip_interleaved(self) -> None:
        """Drop RTP/RTCP frames (``$ channel length data``) that precede a control response, within a cap."""
        skipped = 0
        while True:
            self._need(1)
            if self._buffer[:1] != b"$":
                return
            self._need(4)
            length = int.from_bytes(self._buffer[2:4], "big")
            self._need(4 + length)
            self._buffer = self._buffer[4 + length:]
            skipped += length
            if skipped > MAX_SKIPPED_INTERLEAVED_BYTES:
                raise RtspProtocolError("too_much_interleaved_data")

    def read_interleaved(self) -> tuple[int, bytes]:
        """Next interleaved frame as (channel, payload). Anything else on the wire is a protocol error."""
        self._need(1)
        if self._buffer[:1] != b"$":
            raise RtspProtocolError("interleaved_expected")
        self._need(4)
        channel = self._buffer[1]
        length = int.from_bytes(self._buffer[2:4], "big")
        self._need(4 + length)
        payload = self._buffer[4:4 + length]
        self._buffer = self._buffer[4 + length:]
        return channel, payload

    def request(self, method: str, url: str, extra: dict[str, str] | None = None) -> RtspResponse:
        self._cseq += 1
        cseq = self._cseq
        self._sock.settimeout(self._remaining())
        self._sock.sendall(build_request(method, url, cseq, extra))
        self._skip_interleaved()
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
        body, self._buffer = self._buffer[:length], self._buffer[length:]
        return RtspResponse(response.status, response.reason, response.headers, body)


@dataclass(repr=False)
class RtspProbeHandle:
    """Result of a successful authentication stage.

    Without media verification it holds no socket and no credential. With it, it owns the open connection and
    (only when Basic was used) the Authorization value until the probe ends. Neither is ever printed."""

    has_video: bool
    authenticated: bool  # False when the camera did not ask for credentials
    closed: bool = False
    track: VideoTrack | None = None
    base_url: str | None = None
    setup_url: str | None = None
    exchange: _Exchange | None = field(default=None, repr=False)
    authorization: str | None = field(default=None, repr=False)
    session: str | None = field(default=None, repr=False)

    def __repr__(self) -> str:
        return f"RtspProbeHandle(has_video={self.has_video}, authenticated={self.authenticated}, closed={self.closed}, media={self.exchange is not None})"


class RtspTransport:
    """``Transport`` implementation: TCP check, OPTIONS/DESCRIBE and, when enabled, SETUP/PLAY/frame check."""

    probe_only = True  # a verified session keeps no connection, so the manager may probe the camera again

    def __init__(self, allow_basic_auth: bool = False, verify_media: bool = False, clock: Callable[[], float] = time.monotonic) -> None:
        self._allow_basic = bool(allow_basic_auth)
        self._verify_media = bool(verify_media)
        self._clock = clock
        self._tcp = TcpReachabilityTransport()

    # Stage 1 is plain TCP connect, shared with the TCP-only transport.
    def tcp_check(self, address: Address, port: int, timeout_seconds: float) -> StageOutcome:
        return self._tcp.tcp_check(address, port, timeout_seconds)

    # Stage 2
    def rtsp_authenticate(self, address: Address, port: int, stream_path: str, timeout_seconds: float, credential: Credential) -> StageOutcome:
        deadline = self._clock() + max(0.05, timeout_seconds)
        sock: socket.socket | None = None
        keep = False  # the handle owns the socket only when media verification will continue on it
        try:
            url = build_url(address, port, stream_path)
            sock = socket.create_connection((str(address), port), timeout=max(0.05, timeout_seconds))
            exchange = _Exchange(sock, deadline, self._clock)
            outcome = self._probe(exchange, url, credential)
            keep = outcome.stage is Stage.OK and getattr(outcome.handle, "exchange", None) is not None
            return outcome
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
            if sock is not None and not keep:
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
        authorization: str | None = None
        if describe.status == 401:
            schemes = challenge_schemes(describe)
            if "basic" not in schemes or not self._allow_basic:
                return StageOutcome(Stage.UNSUPPORTED)  # nothing was sent: Digest is not implemented, Basic is opt-in
            authorization = basic_authorization(credential)
            describe = exchange.request("DESCRIBE", url, {"Accept": "application/sdp", "Authorization": authorization})
            if describe.status in (401, 403):
                return StageOutcome(Stage.AUTH_FAILED)  # final: never retried
        if describe.status in (404, 454):
            return StageOutcome(Stage.STREAM_UNAVAILABLE)
        if describe.status != 200:
            return StageOutcome(Stage.ERROR)
        has_video = sdp_has_video(describe)
        handle = RtspProbeHandle(has_video=has_video, authenticated=authorization is not None)
        if self._verify_media and has_video:
            track = parse_video_track(describe)
            if track is not None and track.codec == "H264":
                try:
                    handle.setup_url = resolve_control(url, track.control)
                except ValueError:
                    handle.setup_url = None  # unusable control: stay SDP-only
                if handle.setup_url is not None:
                    handle.track, handle.base_url = track, url
                    handle.exchange, handle.authorization = exchange, authorization
        return StageOutcome(Stage.OK, handle=handle)

    # Stage 3
    def verify_stream(self, handle: object, timeout_seconds: float) -> StageOutcome:
        if not isinstance(handle, RtspProbeHandle) or handle.closed:
            return StageOutcome(Stage.ERROR)
        if handle.exchange is None:
            # SDP only: no media was requested (or could be), so the best answer is RTSP_CAPABLE, never OK.
            return StageOutcome(Stage.RTSP_CAPABLE if handle.has_video else Stage.STREAM_UNAVAILABLE)
        try:
            return self._verify_media_stream(handle, timeout_seconds)
        except (TimeoutError, socket.timeout):
            return StageOutcome(Stage.TIMEOUT)
        except RtspProtocolError as exc:
            log.warning("rtsp media check rejected peer data: reason=%s", exc)
            return StageOutcome(Stage.ERROR)
        except (OSError, ValueError) as exc:
            log.warning("rtsp media check failed: %s", type(exc).__name__)
            return StageOutcome(Stage.ERROR)
        finally:
            self._release(handle, teardown=True)

    def _verify_media_stream(self, handle: RtspProbeHandle, timeout_seconds: float) -> StageOutcome:
        exchange = handle.exchange
        assert exchange is not None and handle.track is not None and handle.setup_url and handle.base_url
        exchange.set_deadline(self._clock() + max(0.05, timeout_seconds))
        auth = {"Authorization": handle.authorization} if handle.authorization else {}

        setup = exchange.request("SETUP", handle.setup_url, {"Transport": "RTP/AVP/TCP;unicast;interleaved=0-1", **auth})
        outcome = self._control_failure(setup, handle)
        if outcome is not None:
            return outcome
        check_interleaved_transport(setup)
        handle.session = parse_session(setup)

        play = exchange.request("PLAY", handle.base_url, {"Session": handle.session, "Range": "npt=0.000-", **auth})
        outcome = self._control_failure(play, handle)
        if outcome is not None:
            return outcome

        verifier = H264FrameVerifier(handle.track.payload_type)
        for _ in range(MAX_RTP_PACKETS):
            channel, payload = exchange.read_interleaved()
            if channel == 1:
                continue  # RTCP is ignored
            if channel != 0:
                raise RtspProtocolError("unexpected_channel")
            if verifier.feed(parse_rtp(payload)):
                return StageOutcome(Stage.OK)
        return StageOutcome(Stage.STREAM_UNAVAILABLE)

    @staticmethod
    def _control_failure(response: RtspResponse, handle: RtspProbeHandle) -> StageOutcome | None:
        """Map a non-200 SETUP/PLAY answer. ``None`` means 200 and the caller continues."""
        if response.status == 200:
            return None
        if response.status in (401, 403):
            # Credentials we sent were refused: final. Credentials we never sent: SDP-only, nothing more to try.
            return StageOutcome(Stage.AUTH_FAILED if handle.authorization else Stage.RTSP_CAPABLE)
        if response.status in (406, 461):  # unsupported transport: cannot verify media on this camera
            return StageOutcome(Stage.RTSP_CAPABLE)
        if response.status in (404, 454):
            return StageOutcome(Stage.STREAM_UNAVAILABLE)
        return StageOutcome(Stage.ERROR)

    def _release(self, handle: RtspProbeHandle, teardown: bool) -> None:
        """Best-effort TEARDOWN (only if a session exists), then close the socket and drop the credential."""
        exchange = handle.exchange
        if exchange is not None:
            if teardown and handle.session and handle.base_url:
                try:
                    exchange.set_deadline(self._clock() + 0.5)
                    auth = {"Authorization": handle.authorization} if handle.authorization else {}
                    exchange.request("TEARDOWN", handle.base_url, {"Session": handle.session, **auth})
                except Exception as exc:  # noqa: BLE001 - cleanup must never raise or log peer data
                    log.debug("rtsp teardown not acknowledged: %s", type(exc).__name__)
            exchange.close()
        handle.exchange = None
        handle.authorization = None
        handle.session = None
        handle.closed = True

    def close(self, handle: object) -> None:
        if isinstance(handle, RtspProbeHandle) and not handle.closed:
            self._release(handle, teardown=True)
