"""Fake RTSP camera for offline tests. NOT part of the shipped package.

Binds to 127.0.0.1 only (any other host is refused at construction). Speaks just enough RTSP for the health
probe and misbehaves on purpose in named scenarios. Credentials are FAKE and exist only here.

The server records what it saw per request but never stores an Authorization value, only whether one was
present and whether it matched the fake credential.
"""

from __future__ import annotations

import base64
import socket
import socketserver
import threading
from dataclasses import dataclass

FAKE_USER = "fake-user"
FAKE_PASSWORD = "fake-pass-not-a-real-secret"

SDP = (
    "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=Fake camera\r\nt=0 0\r\n"
    "m=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=control:track1\r\n"
)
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


@dataclass(frozen=True)
class SeenRequest:
    method: str
    uri: str
    cseq: str
    has_authorization: bool
    authorization_ok: bool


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
                if not self._respond(conn, method, cseq, has_auth, auth_ok):
                    return
        except OSError:
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _respond(self, conn: socket.socket, method: str, cseq: str, has_auth: bool, auth_ok: bool) -> bool:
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
        elif s == AUTH_FAILURE:
            self._reply(conn, "401 Unauthorized", cseq, {"WWW-Authenticate": 'Basic realm="fake"'})
        elif s == AUTH_SUCCESS:
            if auth_ok:
                self._reply(conn, "200 OK", cseq, body=SDP)
            else:
                self._reply(conn, "401 Unauthorized", cseq, {"WWW-Authenticate": 'Basic realm="fake"'})
        else:  # REACHABLE
            self._reply(conn, "200 OK", cseq, body=SDP)
        return True
