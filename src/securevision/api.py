"""Local controller API foundation (read-only, loopback only, standard library).

STATUS: development foundation. NOT production-ready. Limitations are listed in
docs/API_FOUNDATION.md and docs/SECURITY_REVIEW_PHASE02.md. In particular:
  * No TLS. Safe only because it binds to loopback. Any local process can still connect.
  * Authentication is pluggable. Only a TEST provider exists. The default provider denies everything.
  * No rate limiting or lockout yet.
  * Uses http.server, which is not hardened for hostile public traffic.

Controls implemented:
  * Loopback-only bind; non-loopback addresses are refused at construction.
  * Host header must exactly match the bound loopback address (DNS-rebinding defence).
  * Browser-origin defence: any Origin header, or Sec-Fetch-Site other than none, is refused.
    No CORS headers are ever emitted.
  * Read-only: only GET is handled. Other methods receive 405.
  * No request bodies, no query strings, no percent-encoding, no path tricks.
  * Authentication before routing. Bearer tokens only. Tokens are compared as SHA-256 digests in constant time.
  * Deny by default: each route requires a named scope that the principal must hold.
  * Responses are whitelists. Credential references and raw evidence never leave through a generic dict dump.
  * Bounded concurrency (503 when saturated) and a per-connection socket timeout.
  * Safe errors: fixed short codes, no stack traces, no echoed input.
"""

from __future__ import annotations

import hashlib
import hmac
import http.server
import ipaddress
import logging
import re
import socketserver
import threading
from dataclasses import dataclass
from typing import Callable, Mapping, Protocol

log = logging.getLogger("securevision.api")

API_PREFIX = "/api/v1"
REQUEST_TIMEOUT_SECONDS = 5.0
MAX_CONCURRENT_REQUESTS = 8
_BEARER_RE = re.compile(r"^Bearer ([A-Za-z0-9._~+/-]{16,256})$")
_CAMERA_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")

SCOPE_CAMERAS = "cameras:read"
SCOPE_HEALTH = "health:read"
SCOPE_EVENTS = "events:read"

_CAMERA_FIELDS = (
    "camera_id", "display_name", "endpoint", "manufacturer", "model", "enabled",
    "health", "failure_class", "last_checked_at", "created_at", "updated_at",
)
_HEALTH_FIELDS = ("camera_id", "health", "failure_class", "last_checked_at", "consecutive_connectivity_failures", "last_connected_utc", "last_stream_verified_utc")
_EVENT_FIELDS = (
    "event_id", "timestamp_utc", "camera_id", "category", "severity", "detection_source",
    "classification", "verification", "lifecycle", "correlation_id", "evidence",
)


class ApiError(RuntimeError):
    """Raised for invalid API configuration (not for request errors)."""


@dataclass(frozen=True)
class Principal:
    name: str
    scopes: frozenset[str]


class AuthProvider(Protocol):
    def authenticate(self, token: str) -> Principal | None: ...


class UnconfiguredAuthProvider:
    """Default. Denies every request. The API cannot serve data until a provider is supplied."""

    def authenticate(self, token: str) -> Principal | None:
        return None


class TestTokenAuthProvider:
    """TEST ONLY. Holds SHA-256 digests of tokens, never the raw tokens. Not a production identity mechanism."""

    def __init__(self, entries: Mapping[str, tuple[str, frozenset[str]]]) -> None:
        self._entries = [
            (hashlib.sha256(token.encode("utf-8")).digest(), Principal(name, frozenset(scopes)))
            for token, (name, scopes) in entries.items()
        ]

    def authenticate(self, token: str) -> Principal | None:
        digest = hashlib.sha256(token.encode("utf-8")).digest()
        match: Principal | None = None
        for stored, principal in self._entries:  # no early exit: timing does not reveal which entry matched
            if hmac.compare_digest(stored, digest):
                match = principal
        return match


class DataSource(Protocol):
    def list_cameras(self) -> list[dict[str, object]]: ...
    def get_camera(self, camera_id: str) -> dict[str, object] | None: ...
    def get_health(self, camera_id: str) -> dict[str, object] | None: ...
    def list_events(self, limit: int) -> list[dict[str, object]]: ...


def _pick(source: Mapping[str, object], fields: tuple[str, ...]) -> dict[str, object]:
    return {key: source[key] for key in fields if key in source}


def _parse_bearer(header: str | None) -> str | None:
    if header is None:
        return None
    match = _BEARER_RE.fullmatch(header)
    return match.group(1) if match else None


class ApiApp:
    """Routing and authorisation, independent of the HTTP transport (directly testable)."""

    def __init__(self, auth: AuthProvider, data: DataSource) -> None:
        self._auth = auth
        self._data = data

    def authenticate(self, token: str) -> Principal | None:
        try:
            return self._auth.authenticate(token)
        except Exception as exc:  # a broken provider must deny, never allow
            log.error("auth provider error: %s", type(exc).__name__)
            return None

    def route(self, path: str) -> tuple[str, Callable[[], object]] | None:
        """Return (required_scope, handler) for a path, or None. No handler runs before authorisation."""
        if path == f"{API_PREFIX}/cameras":
            return SCOPE_CAMERAS, lambda: [_pick(c, _CAMERA_FIELDS) for c in self._data.list_cameras()]
        if path == f"{API_PREFIX}/events":
            return SCOPE_EVENTS, lambda: [_pick(e, _EVENT_FIELDS) for e in self._data.list_events(50)]
        prefix = f"{API_PREFIX}/cameras/"
        if path.startswith(prefix):
            rest = path[len(prefix):]
            if rest.endswith("/health"):
                camera_id = rest[: -len("/health")]
                if _CAMERA_ID_RE.fullmatch(camera_id):
                    return SCOPE_HEALTH, lambda: self._health(camera_id)
            elif _CAMERA_ID_RE.fullmatch(rest):
                return SCOPE_CAMERAS, lambda: self._camera(rest)
        return None

    def _camera(self, camera_id: str) -> dict[str, object] | None:
        camera = self._data.get_camera(camera_id)
        return None if camera is None else _pick(camera, _CAMERA_FIELDS)

    def _health(self, camera_id: str) -> dict[str, object] | None:
        health = self._data.get_health(camera_id)
        return None if health is None else _pick(health, _HEALTH_FIELDS)


class _Slots:
    """Bounded concurrency. Acquire never blocks: a saturated server answers 503 immediately."""

    def __init__(self, limit: int) -> None:
        self._sem = threading.BoundedSemaphore(limit)

    def try_acquire(self) -> bool:
        return self._sem.acquire(blocking=False)

    def release(self) -> None:
        self._sem.release()


class _Handler(http.server.BaseHTTPRequestHandler):
    server_version = "SecureVisionAPI"
    sys_version = ""

    def log_message(self, format: str, *args: object) -> None:  # route access logging through our logger, without headers
        log.info("api %s %s", self.command, self.path.split("?", 1)[0])

    def do_GET(self) -> None:
        self._guarded(self._handle_get)

    def _method_not_allowed(self) -> None:
        self._reply(405, {"error": "method_not_allowed"}, {"Allow": "GET"})

    do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_HEAD = _method_not_allowed

    def _guarded(self, fn: Callable[[], None]) -> None:
        try:
            fn()
        except Exception as exc:  # never expose internals to the client
            log.error("api internal error: %s", type(exc).__name__)
            self._reply(500, {"error": "internal_error"})

    def _handle_get(self) -> None:
        app: ApiApp = self.server.app  # type: ignore[attr-defined]
        headers = self.headers

        if (headers.get("Host") or "").lower() not in self.server.allowed_hosts:  # type: ignore[attr-defined]
            return self._reply(400, {"error": "invalid_host"})
        if headers.get("Origin") is not None or headers.get("Sec-Fetch-Site", "none").lower() != "none":
            return self._reply(403, {"error": "browser_request_refused"})
        if headers.get("Transfer-Encoding") is not None or headers.get("Content-Length", "0") != "0":
            return self._reply(400, {"error": "body_not_accepted"})

        target = self.path
        if "?" in target or "#" in target:
            return self._reply(400, {"error": "query_not_supported"})
        if "%" in target or "\\" in target or "//" in target or ".." in target:
            return self._reply(400, {"error": "invalid_path"})

        token = _parse_bearer(headers.get("Authorization"))
        principal = app.authenticate(token) if token is not None else None
        if principal is None:
            log.warning("api authentication refused for %s", target)
            return self._reply(401, {"error": "unauthorized"}, {"WWW-Authenticate": "Bearer"})

        routed = app.route(target)
        if routed is None:
            return self._reply(404, {"error": "not_found"})
        scope, handler = routed
        if scope not in principal.scopes:
            return self._reply(403, {"error": "forbidden"})
        payload = handler()
        if payload is None:
            return self._reply(404, {"error": "not_found"})
        return self._reply(200, payload)

    def _reply(self, status: int, body: object, extra: Mapping[str, str] | None = None) -> None:
        data = _json_bytes(body)
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)


def _json_bytes(body: object) -> bytes:
    import json

    return json.dumps(body, sort_keys=True, default=str).encode("utf-8")


class _ThreadingServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, address, handler, app: ApiApp, allowed_hosts: frozenset[str], slots: _Slots) -> None:  # noqa: ANN001
        super().__init__(address, handler)
        self.app = app
        self.allowed_hosts = allowed_hosts
        self._slots = slots

    def process_request(self, request, client_address):  # noqa: ANN001
        if not self._slots.try_acquire():
            try:
                request.sendall(b"HTTP/1.0 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):  # noqa: ANN001
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class ApiServer:
    """Loopback-only API server. Bind with port 0 in tests to receive an ephemeral port."""

    def __init__(
        self,
        host: str,
        port: int,
        auth: AuthProvider,
        data: DataSource,
        request_timeout_seconds: float = REQUEST_TIMEOUT_SECONDS,
        max_concurrent: int = MAX_CONCURRENT_REQUESTS,
    ) -> None:
        try:
            address = ipaddress.ip_address(host)
        except ValueError as exc:
            raise ApiError("API host must be a literal loopback IP address.") from exc
        if not address.is_loopback:
            raise ApiError("The API binds to loopback only. Non-loopback addresses are refused.")
        if port != 0 and not (1024 <= port <= 65535):
            raise ApiError("API port must be 0 (ephemeral, tests only) or 1024-65535.")
        if not (0.5 <= request_timeout_seconds <= 30.0):
            raise ApiError("request_timeout_seconds must be between 0.5 and 30.")
        if not (1 <= max_concurrent <= 64):
            raise ApiError("max_concurrent must be between 1 and 64.")

        handler = type("ApiHandler", (_Handler,), {"timeout": request_timeout_seconds})
        self._app = ApiApp(auth, data)
        self._httpd = _ThreadingServer((host, port), handler, self._app, frozenset(), _Slots(max_concurrent))
        bound_host, bound_port = self._httpd.server_address[:2]
        literal = f"[{bound_host}]" if ":" in str(bound_host) else str(bound_host)
        names = {f"{literal}:{bound_port}"}
        if str(bound_host) == "127.0.0.1":
            names.add(f"localhost:{bound_port}")
        if ":" in str(bound_host):
            names.add(f"localhost:{bound_port}")
        self._httpd.allowed_hosts = frozenset(n.lower() for n in names)
        self._thread: threading.Thread | None = None

    @property
    def address(self) -> tuple[str, int]:
        return self._httpd.server_address[0], self._httpd.server_address[1]

    def start(self) -> None:
        if self._thread is not None:
            raise ApiError("API server already started.")
        self._thread = threading.Thread(target=self._httpd.serve_forever, kwargs={"poll_interval": 0.2}, name="securevision-api", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._thread is None:
            self._httpd.server_close()
            return
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(5.0)
        self._thread = None
