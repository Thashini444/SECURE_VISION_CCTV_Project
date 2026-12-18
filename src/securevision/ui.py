"""Local operator UI: login page and read-only dashboard (standard library, loopback only).

STATUS: development console. NOT production-ready: plain HTTP on loopback (no TLS), so any process on this
computer can reach the port. See docs/UI_DASHBOARD.md.

Design (DECISION_LOG D-039 to D-043):
  * Separate listener from the token API (the API deliberately refuses every browser request). Same loopback
    address, its own port. It cannot bind anything else.
  * Sign-in reuses ``TokenService``: the operator pastes an API token once; the server verifies it and issues an
    opaque random session id in an HttpOnly, SameSite=Strict cookie. The browser never stores the token.
  * Every protected request re-checks that the token behind the session is still active, so revocation and expiry
    end sessions immediately.
  * Idle time is extended only by explicit user activity (``X-SV-Activity: 1`` on GET /ui/session), never by the
    dashboard's background polling. The absolute lifetime is never extended.
  * Read-only. The only state-changing routes are login and logout. Admin actions stay in the CLI.
  * Dashboard data goes through the existing ``ApiApp.route`` so field whitelists and scopes are reused unchanged.
  * Strict CSP (no inline script, no external origins), Host and Origin validation, CSRF token on logout,
    body size limit, bounded concurrency, fixed safe error codes, no echo of input, no token in logs.
"""

from __future__ import annotations

import http.server
import json
import logging
import re
from pathlib import Path
from typing import Callable, Mapping

from .api import (_CAMERA_ID_RE, SCOPE_CAMERAS, SCOPE_EVENTS, SCOPE_HEALTH, ApiApp, ApiError, Principal,
                  _Slots, _ThreadingServer)
from .auth import TokenService
from .sessions import SessionStore

log = logging.getLogger("securevision.ui")

COOKIE_NAME = "sv_session"
SCOPE_STATUS = "status:read"
MAX_BODY_BYTES = 4096
MAX_DRAIN_BYTES = 65536
MAX_TOKEN_CHARS = 128
REQUEST_TIMEOUT_SECONDS = 5.0
MAX_CONCURRENT_REQUESTS = 8
STATIC_DIR = Path(__file__).resolve().parent / "ui_static"

_PAGES = {"/login": "login.html", "/dashboard": "dashboard.html"}
_STATIC = {
    "style.css": "text/css; charset=utf-8",
    "login.js": "text/javascript; charset=utf-8",
    "app.js": "text/javascript; charset=utf-8",
}
_PAGE_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; "
    "form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
)
_DATA_CSP = "default-src 'none'; frame-ancestors 'none'"
_SIGN_IN_FAILED = {"error": "sign_in_failed"}  # the one and only answer to every failed sign-in


class UiError(RuntimeError):
    """Invalid UI configuration or missing assets (not for request errors)."""


class _Reject(Exception):
    def __init__(self, status: int, code: str) -> None:
        self.status, self.code = status, code


def _json_bytes(body: object) -> bytes:
    return json.dumps(body, sort_keys=True, default=str).encode("utf-8")


class UiApp:
    """Request logic, independent of the socket layer."""

    def __init__(
        self,
        tokens: TokenService,
        sessions: SessionStore,
        api: ApiApp,
        status: Callable[[], Mapping[str, object]],
        cookie_max_age: int,
        audit: Callable[[str, str, str], None] | None = None,
        static_dir: Path = STATIC_DIR,
    ) -> None:
        self.tokens = tokens
        self.sessions = sessions
        self.api = api
        self.status = status
        self.cookie_max_age = cookie_max_age
        self.audit = audit
        self.files: dict[str, tuple[bytes, str]] = {}
        for name, ctype in _STATIC.items():
            self.files[name] = (self._load(static_dir, name), ctype)
        for page in _PAGES.values():
            self.files[page] = (self._load(static_dir, page), "text/html; charset=utf-8")

    @staticmethod
    def _load(directory: Path, name: str) -> bytes:
        path = Path(directory) / name
        try:
            return path.read_bytes()
        except OSError:
            raise UiError(f"UI asset missing: {name}") from None

    def record(self, kind: str, subject: str, detail: str = "") -> None:
        if self.audit is None:
            return
        try:
            self.audit(kind, subject, detail)
        except Exception:
            log.error("A UI audit record could not be written.")


class _Handler(http.server.BaseHTTPRequestHandler):
    server_version = "SecureVisionUI"
    sys_version = ""

    # ------------------------------------------------------------------ plumbing
    def log_message(self, format: str, *args: object) -> None:  # path only: no headers, cookies, bodies or queries
        log.info("ui %s %s", self.command, self.path.split("?", 1)[0][:80])

    def do_GET(self) -> None:
        self._guarded("GET")

    def do_POST(self) -> None:
        self._guarded("POST")

    def _other_method(self) -> None:
        self._send(405, _json_bytes({"error": "method_not_allowed"}), "application/json; charset=utf-8", _DATA_CSP, {"Allow": "GET, POST"})

    do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_HEAD = _other_method

    def _guarded(self, method: str) -> None:
        self._body_read = False
        try:
            try:
                self._dispatch(method)
            except _Reject as rejection:
                self._json(rejection.status, {"error": rejection.code})
            except (ConnectionError, TimeoutError):
                raise
            except Exception as exc:  # never expose internals to the client
                log.error("ui internal error: %s", type(exc).__name__)
                self._json(500, {"error": "internal_error"})
            self._drain_unread_body(method)
        except (ConnectionError, TimeoutError):
            log.info("ui client disconnected before the response completed")

    def _drain_unread_body(self, method: str) -> None:
        """Read (and discard) a small unread POST body after the reply was sent.

        Closing a socket that still holds unread request bytes makes Windows reset the connection, which can
        destroy the reply before the client reads it. The read is bounded in size and by the socket timeout.
        """
        if method != "POST" or self._body_read:
            return
        length = self.headers.get("Content-Length", "")
        if length.isdigit() and 0 < int(length) <= MAX_DRAIN_BYTES:
            try:
                self.rfile.read(int(length))
            except OSError:
                pass

    @property
    def _ui(self) -> UiApp:
        return self.server.app  # type: ignore[attr-defined]

    def _send(self, status: int, data: bytes, content_type: str, csp: str, extra: Mapping[str, str] | None = None,
              cookies: tuple[str, ...] = ()) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", csp)
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        for cookie in cookies:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(data)

    def _json(self, status: int, body: object, cookies: tuple[str, ...] = (), extra: Mapping[str, str] | None = None) -> None:
        self._send(status, _json_bytes(body), "application/json; charset=utf-8", _DATA_CSP, extra, cookies)

    def _redirect(self, location: str) -> None:
        self._send(302, b"", "text/plain; charset=utf-8", _DATA_CSP, {"Location": location})

    # ------------------------------------------------------------------ request validation
    def _validate(self, method: str) -> None:
        headers = self.headers
        allowed_hosts = self.server.allowed_hosts  # type: ignore[attr-defined]
        if (headers.get("Host") or "").lower() not in allowed_hosts:
            raise _Reject(400, "invalid_host")
        origins = {f"http://{h}" for h in allowed_hosts}
        origin = headers.get("Origin")
        fetch_site = headers.get("Sec-Fetch-Site")
        if method == "POST":
            if origin is None or origin.lower() not in origins:
                raise _Reject(403, "origin_refused")
            if fetch_site is not None and fetch_site.lower() != "same-origin":
                raise _Reject(403, "origin_refused")
        else:
            if origin is not None and origin.lower() not in origins:
                raise _Reject(403, "origin_refused")
            if fetch_site is not None and fetch_site.lower() not in ("same-origin", "none"):
                raise _Reject(403, "origin_refused")
        target = self.path
        if "?" in target or "#" in target:
            raise _Reject(400, "query_not_supported")
        if "%" in target or "\\" in target or "//" in target or ".." in target or not target.startswith("/"):
            raise _Reject(400, "invalid_path")
        if headers.get("Transfer-Encoding") is not None:
            raise _Reject(400, "body_not_accepted")

    def _read_json_body(self) -> object:
        length_text = self.headers.get("Content-Length")
        if length_text is None or not length_text.isdigit() or len(length_text) > 6:
            raise _Reject(400, "bad_request")
        length = int(length_text)
        if length > MAX_BODY_BYTES:
            raise _Reject(413, "body_too_large")
        content_type = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            raise _Reject(415, "unsupported_media_type")
        raw = self.rfile.read(length) if length else b""
        self._body_read = True
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
            raise _Reject(400, "bad_request") from None

    def _session_id(self) -> str | None:
        for part in (self.headers.get("Cookie") or "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == COOKIE_NAME:
                return value
        return None

    def _authenticated(self, touch: bool = False):  # noqa: ANN202
        """Return (session id, session view, fresh Principal) or None. Re-checks the token on every call."""
        ui = self._ui
        session_id = self._session_id()
        found = ui.sessions.get(session_id, touch=touch)
        if found is None:
            return None
        session, view = found
        principal = ui.tokens.lookup_active(session.token_id)
        if principal is None:  # revoked, expired or unknown: the session ends now
            ui.sessions.destroy(session_id)
            return None
        return session_id, session, view, principal

    # ------------------------------------------------------------------ routing
    def _dispatch(self, method: str) -> None:
        self._validate(method)
        path = self.path
        if method == "GET":
            if self.headers.get("Content-Length", "0") != "0":
                raise _Reject(400, "body_not_accepted")
            return self._get(path)
        return self._post(path)

    def _get(self, path: str) -> None:
        ui = self._ui
        if path == "/":
            return self._redirect("/dashboard" if self._authenticated() else "/login")
        if path in _PAGES:
            signed_in = self._authenticated() is not None
            if path == "/login" and signed_in:
                return self._redirect("/dashboard")
            if path == "/dashboard" and not signed_in:
                return self._redirect("/login")
            data, ctype = ui.files[_PAGES[path]]
            return self._send(200, data, ctype, _PAGE_CSP)
        if path.startswith("/static/"):
            entry = ui.files.get(path[len("/static/"):]) if path[len("/static/"):] in _STATIC else None
            if entry is None:
                raise _Reject(404, "not_found")
            return self._send(200, entry[0], entry[1], _PAGE_CSP)
        if path == "/ui/session" or path.startswith("/ui/data/"):
            return self._get_protected(path)
        if path in ("/ui/login", "/ui/logout"):
            raise _Reject(405, "method_not_allowed")
        raise _Reject(404, "not_found")

    def _get_protected(self, path: str) -> None:
        touch = path == "/ui/session" and self.headers.get("X-SV-Activity") == "1"
        auth = self._authenticated(touch=touch)
        if auth is None:
            raise _Reject(401, "unauthorized")
        _, _, view, principal = auth
        if path == "/ui/session":
            return self._json(200, {
                "principal": view.principal,
                "scopes": sorted(principal.scopes),
                "csrf_token": view.csrf_token,
                "idle_seconds_remaining": int(view.idle_remaining),
                "absolute_seconds_remaining": int(view.absolute_remaining),
            })
        if path == "/ui/data/status":
            return self._data(principal, SCOPE_STATUS, self._ui.status)
        if path == "/ui/data/cameras":
            return self._api_data(principal, "/api/v1/cameras")
        if path == "/ui/data/events":
            return self._api_data(principal, "/api/v1/events")
        match = re.fullmatch(r"/ui/data/cameras/([^/]+)/health", path)
        if match and _CAMERA_ID_RE.fullmatch(match.group(1)):
            return self._api_data(principal, f"/api/v1/cameras/{match.group(1)}/health")
        raise _Reject(404, "not_found")

    def _api_data(self, principal: Principal, api_path: str) -> None:
        routed = self._ui.api.route(api_path)
        if routed is None:
            raise _Reject(404, "not_found")
        scope, handler = routed
        self._data(principal, scope, handler)

    def _data(self, principal: Principal, scope: str, producer: Callable[[], object]) -> None:
        if scope not in principal.scopes:
            raise _Reject(403, "forbidden")
        payload = producer()
        if payload is None:
            raise _Reject(404, "not_found")
        self._json(200, payload)

    def _post(self, path: str) -> None:
        if path == "/ui/login":
            return self._login()
        if path == "/ui/logout":
            return self._logout()
        if path in _PAGES or path in ("/", "/ui/session") or path.startswith(("/ui/data/", "/static/")):
            raise _Reject(405, "method_not_allowed")
        raise _Reject(404, "not_found")

    def _login(self) -> None:
        ui = self._ui
        body = self._read_json_body()
        token = body.get("token") if isinstance(body, dict) else None
        result = ui.tokens.authenticate_with_id(token) if isinstance(token, str) and 0 < len(token) <= MAX_TOKEN_CHARS else None
        if result is None:
            return self._json(401, _SIGN_IN_FAILED)  # identical for unknown, wrong, malformed, revoked, expired, cooling down
        token_id, principal = result
        ui.sessions.destroy(self._session_id())  # never reuse an existing session id (fixation)
        session_id, _ = ui.sessions.create(token_id, principal.name)
        ui.record("ui_login", token_id, f"principal={principal.name}")
        cookie = f"{COOKIE_NAME}={session_id}; HttpOnly; SameSite=Strict; Path=/; Max-Age={ui.cookie_max_age}"
        self._json(200, {"ok": True}, cookies=(cookie,))

    def _logout(self) -> None:
        ui = self._ui
        if self.headers.get("Content-Length", "0") not in ("0", ""):
            self._read_json_body()  # drain and validate; content is ignored
        clear = f"{COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
        auth = self._authenticated()
        if auth is not None:
            session_id, session, _, _ = auth
            if not session.check_csrf(self.headers.get("X-CSRF-Token")):
                raise _Reject(403, "csrf_refused")
            ui.sessions.destroy(session_id)
            ui.record("ui_logout", session.token_id, "")
        self._json(200, {"ok": True}, cookies=(clear,))  # idempotent: signed out either way


class UiServer:
    """Loopback-only UI listener. Bind with port 0 in tests to receive an ephemeral port."""

    def __init__(
        self,
        host: str,
        port: int,
        app: UiApp,
        request_timeout_seconds: float = REQUEST_TIMEOUT_SECONDS,
        max_concurrent: int = MAX_CONCURRENT_REQUESTS,
    ) -> None:
        import ipaddress

        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            raise ApiError("UI host must be a literal loopback IP address.") from None
        if not address.is_loopback:
            raise ApiError("The UI binds to loopback only. Non-loopback addresses are refused.")
        if port != 0 and not (1024 <= port <= 65535):
            raise ApiError("UI port must be 0 (ephemeral, tests only) or 1024-65535.")
        if not (0.5 <= request_timeout_seconds <= 30.0):
            raise ApiError("request_timeout_seconds must be between 0.5 and 30.")
        if not (1 <= max_concurrent <= 64):
            raise ApiError("max_concurrent must be between 1 and 64.")
        handler = type("UiHandler", (_Handler,), {"timeout": request_timeout_seconds})
        self._app = app
        self._httpd = _ThreadingServer((host, port), handler, app, frozenset(), _Slots(max_concurrent))  # type: ignore[arg-type]
        bound_host, bound_port = self._httpd.server_address[:2]
        literal = f"[{bound_host}]" if ":" in str(bound_host) else str(bound_host)
        names = {f"{literal}:{bound_port}", f"localhost:{bound_port}"}
        self._httpd.allowed_hosts = frozenset(n.lower() for n in names)
        self._thread = None

    @property
    def address(self) -> tuple[str, int]:
        host, port = self._httpd.server_address[:2]
        return str(host), int(port)

    def start(self) -> None:
        import threading

        if self._thread is not None:
            raise ApiError("The UI server is already started.")
        self._thread = threading.Thread(target=self._httpd.serve_forever, name="securevision-ui", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._thread is not None:
            self._httpd.shutdown()
            self._thread.join(timeout=5)
            self._thread = None
        self._httpd.server_close()
        self._app.sessions.clear()
