"""Fake RTSP camera for offline tests. NOT part of the shipped package.

Binds to 127.0.0.1 only (any other host is refused at construction). Speaks just enough RTSP for the health
probe and misbehaves on purpose in named scenarios. Credentials are FAKE and exist only here.

The server records what it saw per request but never stores an Authorization value, only whether one was
present and whether it matched the fake credential.

Media: SETUP/PLAY/TEARDOWN are supported with RTP interleaved on the RTSP TCP connection. The "frames" are
structurally valid H.264 RTP packets (SPS/PPS in a STAP-A, an IDR slice split over FU-A fragments, then
single-NAL P slices) filled with filler bytes. They are NOT decodable video. Named scenarios corrupt them on
purpose (bad RTP version, forbidden NAL bit, sequence gap, wrong payload type, fragment without start,
no frames, disconnect mid-stream).
"""

from __future__ import annotations

import base64
import select
import socket
import socketserver
import threading
import time
from dataclasses import dataclass

FAKE_USER = "fake-user"
FAKE_PASSWORD = "fake-pass-not-a-real-secret"

SDP = (
    "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=Fake camera\r\nt=0 0\r\n"
    "m=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=control:track1\r\n"
)
SDP_H265 = SDP.replace("H264/90000", "H265/90000")
SESSION_ID = "FAKE5E55"
SDP_NO_VIDEO = "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=Fake camera\r\nt=0 0\r\nm=audio 0 RTP/AVP 0\r\n"

# Scenario names
REACHABLE = "reachable"            # OPTIONS + DESCRIBE succeed, no authentication required
AUTH_SUCCESS = "auth_success"      # Basic challenge, accepts the fake credentials
AUTH_FAILURE = "auth_failure"      # Basic challenge, rejects every credential
DIGEST_ONLY = "digest_only"        # Digest challenge only (the probe must not send credentials)
TIMEOUT = "timeout"                # accepts, reads the request, never answers
MALFORMED = "malformed"            # not RTSP at all
WRONG_CSEQ = "wrong_cseq"          # valid RTSP whose CSeq does not echo the request
OVERSIZED_HEAD = "oversized_head"  # endless header block
DROP = "drop"                      # closes the connection after reading the request
NOT_FOUND = "not_found"            # DESCRIBE answers 404
NO_VIDEO = "no_video"              # DESCRIBE succeeds but the SDP has no video track
NO_DESCRIBE = "no_describe"        # OPTIONS does not offer DESCRIBE
SERVER_ERROR = "server_error"      # DESCRIBE answers 503
# --- media scenarios (SETUP/PLAY). REACHABLE and AUTH_SUCCESS also stream valid frames when asked.
MEDIA_NO_FRAMES = "media_no_frames"        # SETUP/PLAY succeed, only RTCP is sent
MEDIA_BAD_RTP = "media_bad_rtp"            # first RTP packet has version 1
MEDIA_BAD_NAL = "media_bad_nal"            # first NAL has the forbidden bit set
MEDIA_SEQ_GAP = "media_seq_gap"            # a sequence number is skipped inside the first frame
MEDIA_WRONG_PT = "media_wrong_pt"          # payload type differs from the SDP
MEDIA_FU_NO_START = "media_fu_no_start"    # first packet is a middle FU-A fragment
MEDIA_DISCONNECT = "media_disconnect"      # connection drops in the middle of an interleaved frame
SETUP_UNSUPPORTED = "setup_unsupported"    # SETUP answers 461
SETUP_AUTH_REQUIRED = "setup_auth_required"  # anonymous DESCRIBE works but SETUP demands Basic credentials
AUTH_SETUP_REJECTED = "auth_setup_rejected"  # DESCRIBE accepts the credentials, SETUP always answers 401
SDP_UNSUPPORTED_CODEC = "sdp_unsupported_codec"  # H.265 video: SDP-only result


@dataclass(frozen=True)
class SeenRequest:
    method: str
    uri: str
    cseq: str
    has_authorization: bool
    authorization_ok: bool


SSRC = 0x1BADB002
SPS = bytes([0x67, 0x42, 0x00, 0x1E, 0xDA, 0x05, 0x07, 0xE8])
PPS = bytes([0x68, 0xCE, 0x3C, 0x80])
STAP_A = bytes([0x78]) + len(SPS).to_bytes(2, "big") + SPS + len(PPS).to_bytes(2, "big") + PPS
IDR = bytes([0x65]) + bytes(range(1, 181))      # NAL type 5 (filler, not decodable)
P_SLICE = bytes([0x41]) + bytes(60)             # NAL type 1


def rtp_packet(seq: int, timestamp: int, payload: bytes, *, marker: bool = False, payload_type: int = 96, version: int = 2) -> bytes:
    header = bytes([version << 6, (0x80 if marker else 0) | payload_type]) + seq.to_bytes(2, "big")
    return header + timestamp.to_bytes(4, "big") + SSRC.to_bytes(4, "big") + payload


def interleave(channel: int, data: bytes) -> bytes:
    return b"$" + bytes([channel]) + len(data).to_bytes(2, "big") + data


def fu_a_fragments(nal: bytes, size: int = 70) -> list[bytes]:
    indicator, nal_type, body = (nal[0] & 0xE0) | 28, nal[0] & 0x1F, nal[1:]
    chunks = [body[i:i + size] for i in range(0, len(body), size)]
    out = []
    for i, chunk in enumerate(chunks):
        flags = (0x80 if i == 0 else 0) | (0x40 if i == len(chunks) - 1 else 0)
        out.append(bytes([indicator, flags | nal_type]) + chunk)
    return out


def closed_port() -> int:
    """A loopback port with nothing listening (the 'unavailable camera' scenario)."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = False
    daemon_threads = True


class FakeRtspCamera:
    def __init__(self, scenario: str, host: str = "127.0.0.1") -> None:
        if host != "127.0.0.1":
            raise ValueError("the fake camera binds to 127.0.0.1 only")
        self.scenario = scenario
        self.requests: list[SeenRequest] = []
        self.connections = 0
        self.teardowns = 0
        self.frames_sent = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        camera = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                camera._serve(self.request)

        self._server = _Server(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)

    # -------------------------------------------------------------------------------- lifecycle
    def start(self) -> "FakeRtspCamera":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)

    def __enter__(self) -> "FakeRtspCamera":
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.stop()

    # -------------------------------------------------------------------------------- inspection
    def seen(self, method: str | None = None) -> list[SeenRequest]:
        with self._lock:
            return [r for r in self.requests if method is None or r.method == method]

    def credentialed(self) -> list[SeenRequest]:
        return [r for r in self.seen() if r.has_authorization]

    # -------------------------------------------------------------------------------- protocol
    def _read_request(self, conn: socket.socket) -> tuple[str, str, dict[str, str]] | None:
        data = b""
        conn.settimeout(5)
        try:
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(4096)
                if not chunk or len(data) > 16384:
                    return None
                data += chunk
        except OSError:
            return None
        lines = data.split(b"\r\n\r\n", 1)[0].decode("ascii", "replace").split("\r\n")
        parts = lines[0].split(" ")
        headers = {}
        for line in lines[1:]:
            name, _, value = line.partition(":")
            headers[name.strip().lower()] = value.strip()
        return (parts[0], parts[1] if len(parts) > 1 else "", headers)

    def _authorization_ok(self, headers: dict[str, str]) -> bool:
        expected = "Basic " + base64.b64encode(f"{FAKE_USER}:{FAKE_PASSWORD}".encode()).decode()
        return headers.get("authorization") == expected

    def _reply(self, conn: socket.socket, status: str, cseq: str, headers: dict[str, str] | None = None, body: str = "") -> None:
        lines = [f"RTSP/1.0 {status}", f"CSeq: {cseq}"]
        for name, value in (headers or {}).items():
            lines.append(f"{name}: {value}")
        if body:
            lines.append("Content-Type: application/sdp")
            lines.append(f"Content-Length: {len(body.encode())}")
        conn.sendall(("\r\n".join(lines) + "\r\n\r\n" + body).encode())

    def _serve(self, conn: socket.socket) -> None:
        with self._lock:
            self.connections += 1
        try:
            while not self._stop.is_set():
                request = self._read_request(conn)
                if request is None:
                    return
                method, uri, headers = request
                cseq = headers.get("cseq", "0")
                has_auth = "authorization" in headers
                auth_ok = has_auth and self._authorization_ok(headers)
                with self._lock:
                    self.requests.append(SeenRequest(method, uri, cseq, has_auth, auth_ok))
                if not self._respond(conn, method, cseq, has_auth, auth_ok, headers):
                    return
        except OSError:
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _respond(self, conn: socket.socket, method: str, cseq: str, has_auth: bool, auth_ok: bool, headers: dict[str, str]) -> bool:
        s = self.scenario
        if s == TIMEOUT:
            self._stop.wait(10)
            return False
        if s == DROP:
            return False
        if s == MALFORMED:
            conn.sendall(b"this is not rtsp\r\n\r\n")
            return False
        if s == OVERSIZED_HEAD:
            conn.sendall(b"RTSP/1.0 200 OK\r\n" + b"X-Pad: " + b"A" * 20000)
            return False
        if s == WRONG_CSEQ:
            self._reply(conn, "200 OK", "9999", {"Public": "OPTIONS, DESCRIBE"})
            return True
        if method == "OPTIONS":
            public = "OPTIONS, PLAY" if s == NO_DESCRIBE else "OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN"
            self._reply(conn, "200 OK", cseq, {"Public": public})
            return True
        if method in ("SETUP", "PLAY", "TEARDOWN"):
            return self._media_method(conn, method, cseq, auth_ok, headers)
        if method != "DESCRIBE":
            self._reply(conn, "405 Method Not Allowed", cseq)
            return True
        if s == NOT_FOUND:
            self._reply(conn, "404 Not Found", cseq)
        elif s == SERVER_ERROR:
            self._reply(conn, "503 Service Unavailable", cseq)
        elif s == NO_VIDEO:
            self._reply(conn, "200 OK", cseq, body=SDP_NO_VIDEO)
        elif s == DIGEST_ONLY:
            self._reply(conn, "401 Unauthorized", cseq, {"WWW-Authenticate": 'Digest realm="fake", nonce="0123456789abcdef"'})
        elif s == SDP_UNSUPPORTED_CODEC:
            self._reply(conn, "200 OK", cseq, body=SDP_H265)
        elif s == AUTH_FAILURE:
            self._reply(conn, "401 Unauthorized", cseq, {"WWW-Authenticate": 'Basic realm="fake"'})
        elif s in (AUTH_SUCCESS, AUTH_SETUP_REJECTED):
            if auth_ok:
                self._reply(conn, "200 OK", cseq, body=SDP)
            else:
                self._reply(conn, "401 Unauthorized", cseq, {"WWW-Authenticate": 'Basic realm="fake"'})
        else:  # REACHABLE
            self._reply(conn, "200 OK", cseq, body=SDP)
        return True

    # -------------------------------------------------------------------------------- media
    def _challenge(self, conn: socket.socket, cseq: str) -> None:
        self._reply(conn, "401 Unauthorized", cseq, {"WWW-Authenticate": 'Basic realm="fake"'})

    def _media_method(self, conn: socket.socket, method: str, cseq: str, auth_ok: bool, headers: dict[str, str]) -> bool:
        s = self.scenario
        if method == "TEARDOWN":
            with self._lock:
                self.teardowns += 1
            self._reply(conn, "200 OK", cseq, {"Session": SESSION_ID})
            return False
        if s in (SETUP_AUTH_REQUIRED, AUTH_SETUP_REJECTED) or (s == AUTH_SUCCESS and not auth_ok):
            self._challenge(conn, cseq)
            return True
        if method == "SETUP":
            transport = headers.get("transport", "").lower()
            if s == SETUP_UNSUPPORTED or "rtp/avp/tcp" not in transport or "interleaved=0-1" not in transport:
                self._reply(conn, "461 Unsupported Transport", cseq)
                return True
            self._reply(conn, "200 OK", cseq, {"Session": SESSION_ID + ";timeout=60",
                                               "Transport": "RTP/AVP/TCP;unicast;interleaved=0-1"})
            return True
        # PLAY
        if headers.get("session", "").split(";")[0] != SESSION_ID:
            self._reply(conn, "454 Session Not Found", cseq)
            return True
        self._reply(conn, "200 OK", cseq, {"Session": SESSION_ID, "RTP-Info": "url=track1;seq=0;rtptime=0"})
        self._stream(conn)
        return False

    def _media_packets(self):
        s = self.scenario
        payload_type = 97 if s == MEDIA_WRONG_PT else 96
        fragments = fu_a_fragments(IDR)
        first = [(STAP_A, False)] + [(f, i == len(fragments) - 1) for i, f in enumerate(fragments)]
        if s == MEDIA_FU_NO_START:
            first = [(f, i == len(fragments) - 2) for i, f in enumerate(fragments[1:])]
        state = {"seq": 0, "index": 0}

        def emit(payload: bytes, marker: bool, timestamp: int) -> bytes:
            index = state["index"]
            if s == MEDIA_BAD_NAL and index == 0:
                payload = bytes([payload[0] | 0x80]) + payload[1:]
            if s == MEDIA_SEQ_GAP and index == 1:
                state["seq"] += 1
            version = 1 if (s == MEDIA_BAD_RTP and index == 0) else 2
            packet = rtp_packet(state["seq"], timestamp, payload, marker=marker, payload_type=payload_type, version=version)
            state["seq"] = (state["seq"] + 1) & 0xFFFF
            state["index"] += 1
            return interleave(0, packet)

        yield interleave(1, b"\x80\xc8\x00\x06" + bytes(24))  # an RTCP sender report: the client must ignore it
        if s == MEDIA_NO_FRAMES:
            return
        for payload, marker in first:
            yield emit(payload, marker, 0)
        timestamp = 0
        while True:
            timestamp += 3000
            yield emit(P_SLICE, True, timestamp)

    def _stream(self, conn: socket.socket) -> None:
        if self.scenario == MEDIA_DISCONNECT:
            conn.sendall(b"$\x00\x00\x40" + b"\x80\x60\x00")  # promises 64 bytes, delivers 3, then drops
            return
        for chunk in self._media_packets():
            if self._stop.is_set():
                return
            try:
                conn.sendall(chunk)
            except OSError:
                return
            with self._lock:
                self.frames_sent += 1
            if self._poll_teardown(conn, 0.003):
                return
            time.sleep(0.002)
        while not self._stop.is_set():  # finite stream (no frames, malformed): wait for the client to leave
            if self._poll_teardown(conn, 0.05):
                return

    def _poll_teardown(self, conn: socket.socket, wait: float) -> bool:
        try:
            readable, _, _ = select.select([conn], [], [], wait)
        except (OSError, ValueError):
            return True
        if not readable:
            return False
        request = self._read_request(conn)
        if request is None:
            return True
        method, uri, headers = request
        cseq = headers.get("cseq", "0")
        with self._lock:
            self.requests.append(SeenRequest(method, uri, cseq, "authorization" in headers, self._authorization_ok(headers)))
        if method == "TEARDOWN":
            with self._lock:
                self.teardowns += 1
            try:
                self._reply(conn, "200 OK", cseq, {"Session": SESSION_ID})
            except OSError:
                pass
            return True
        return False
