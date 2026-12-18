import http.client
import json
import logging
import socket
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from securevision.api import ApiApp, ApiError, UnconfiguredAuthProvider
from securevision.auth import TokenService
from securevision.config import AuthConfig
from securevision.db import Database
from securevision.eventdb import LifecycleLog, SqliteEventStore
from securevision.sessions import SessionStore
from securevision.ui import COOKIE_NAME, UiApp, UiServer

START = datetime(2026, 12, 18, 8, 0, 0, tzinfo=timezone.utc)
XSS = "<script>alert(1)</script>"


class Clock:
    def __init__(self):
        self.now = START
        self.mono = 5000.0

    def utc(self):
        return self.now

    def monotonic(self):
        return self.mono

    def advance(self, seconds):
        self.now += timedelta(seconds=seconds)
        self.mono += seconds


class FakeData:
    def list_cameras(self):
        return [{"camera_id": "lobby-01", "display_name": XSS, "endpoint": "192.168.10.21:554", "manufacturer": "X", "model": "Y",
                 "enabled": True, "health": "degraded", "failure_class": "unverified", "last_checked_at": "t",
                 "created_at": "t", "updated_at": "t", "credential_ref": "SHOULD-NOT-LEAK", "stream_path": "/secret"}]

    def get_camera(self, camera_id):
        return self.list_cameras()[0] if camera_id == "lobby-01" else None

    def get_health(self, camera_id):
        if camera_id != "lobby-01":
            return None
        return {"camera_id": camera_id, "health": "degraded", "failure_class": "unverified", "last_checked_at": "t",
                "consecutive_connectivity_failures": 0, "last_connected_utc": "t", "last_stream_verified_utc": None}

    def list_events(self, limit):
        return [{"event_id": "e1", "timestamp_utc": "t", "camera_id": "lobby-01", "category": "stream", "severity": "low",
                 "detection_source": "health_monitor", "classification": "observation", "verification": "unverified",
                 "lifecycle": "open", "correlation_id": "c1", "evidence": {"detail": XSS}}]


def status():
    return {"runtime": {"uptime_seconds": 5}, "cameras": {"total": 1, "by_health": {"degraded": 1}, "operational": 0},
            "events": {"count": 1, "chain_mode": "chain", "last_verification": {"ok": True}},
            "transport": "tcp_reachability_only", "authentication": "token_over_loopback_http_no_tls"}


class UiBase(unittest.TestCase):
    policy = AuthConfig(token_lifetime_days=30, max_failures=3, failure_window_seconds=60.0, cooldown_seconds=120.0)
    max_concurrent = 8

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.db = Database(Path(self._tmp.name) / "sv.db", create=True)
        self.addCleanup(self.db.close)
        self.events = SqliteEventStore(self.db, "chain")
        self.clock = Clock()
        self.tokens = TokenService(self.db, self.policy, self.events.append, self.clock.utc, self.clock.monotonic)
        self.sessions = SessionStore(900, 28800, 8, self.clock.monotonic)
        lifecycle = LifecycleLog(self.db)
        app = UiApp(self.tokens, self.sessions, ApiApp(UnconfiguredAuthProvider(), FakeData()), status, 28800,
                    audit=lambda kind, subject, detail: lifecycle.append(kind, subject, detail))
        self.server = UiServer("127.0.0.1", 0, app, request_timeout_seconds=2.0, max_concurrent=self.max_concurrent)
        self.server.start()
        self.addCleanup(self.server.stop)
        self.host, self.port = self.server.address
        self.created = self.tokens.create("viewer")

    # ------------------------------------------------------------------ helpers
    def req(self, method="GET", path="/login", headers=None, body=None, cookie=None, host=None, origin="same", ctype="application/json"):
        h = {"Host": host if host is not None else f"127.0.0.1:{self.port}"}
        if method == "POST":
            if origin == "same":
                h["Origin"] = f"http://127.0.0.1:{self.port}"
            elif origin is not None:
                h["Origin"] = origin
            if ctype:
                h["Content-Type"] = ctype
        if cookie:
            h["Cookie"] = f"{COOKIE_NAME}={cookie}"
        h.update(headers or {})
        conn = http.client.HTTPConnection(self.host, self.port, timeout=5)
        try:
            if isinstance(body, (dict, list)):
                body = json.dumps(body)
            conn.request(method, path, body=body, headers=h)
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, data
        finally:
            conn.close()

    def login(self, token=None):
        status_code, headers, body = self.req("POST", "/ui/login", body={"token": token or self.created.token})
        cookie = None
        for part in headers.get("set-cookie", "").split(";"):
            if part.strip().startswith(COOKIE_NAME + "="):
                cookie = part.strip().split("=", 1)[1]
        return status_code, cookie, headers, body

    def signed_in(self):
        code, cookie, _, _ = self.login()
        self.assertEqual(code, 200)
        return cookie

    def session_info(self, cookie):
        code, _, body = self.req("GET", "/ui/session", cookie=cookie)
        self.assertEqual(code, 200)
        return json.loads(body)

    def bad_token(self):
        return self.created.token[:-1] + ("A" if self.created.token[-1] != "A" else "B")


class PageAndAccessTests(UiBase):
    def test_login_page_is_public_and_hardened(self):
        code, headers, body = self.req("GET", "/login")
        self.assertEqual(code, 200)
        self.assertIn(b"Sign in", body)
        csp = headers["content-security-policy"]
        for needed in ("default-src 'none'", "script-src 'self'", "frame-ancestors 'none'", "base-uri 'none'"):
            self.assertIn(needed, csp)
        for banned in ("unsafe-inline", "unsafe-eval", "http:", "https:", "*"):
            self.assertNotIn(banned, csp)

    def test_security_headers_on_every_kind_of_response(self):
        cookie = self.signed_in()
        for method, path, ck in (("GET", "/login", None), ("GET", "/dashboard", cookie), ("GET", "/static/app.js", None),
                                 ("GET", "/ui/session", cookie), ("GET", "/ui/data/cameras", cookie), ("GET", "/nope", None),
                                 ("GET", "/ui/data/cameras", None), ("GET", "/", None), ("PUT", "/login", None)):
            code, h, _ = self.req(method, path, cookie=ck)
            self.assertEqual(h.get("cache-control"), "no-store", (path, code))
            self.assertEqual(h.get("x-content-type-options"), "nosniff", path)
            self.assertEqual(h.get("x-frame-options"), "DENY", path)
            self.assertEqual(h.get("referrer-policy"), "no-referrer", path)
            self.assertIn("frame-ancestors 'none'", h.get("content-security-policy", ""), path)
            self.assertEqual(h.get("cross-origin-resource-policy"), "same-origin", path)
            self.assertNotIn("access-control-allow-origin", h)

    def test_dashboard_requires_a_session(self):
        code, headers, body = self.req("GET", "/dashboard")
        self.assertEqual((code, headers["location"]), (302, "/login"))
        self.assertNotIn(b"Cameras", body)
        self.assertEqual(self.req("GET", "/")[1]["location"], "/login")

    def test_every_data_route_requires_a_session(self):
        for path in ("/ui/session", "/ui/data/status", "/ui/data/cameras", "/ui/data/events", "/ui/data/cameras/lobby-01/health"):
            code, _, body = self.req("GET", path)
            self.assertEqual(code, 401, path)
            self.assertEqual(json.loads(body), {"error": "unauthorized"})
        for bogus in ("garbage", "a" * 43, "../x", ""):
            self.assertEqual(self.req("GET", "/ui/data/cameras", cookie=bogus)[0], 401)

    def test_signed_in_flow(self):
        cookie = self.signed_in()
        self.assertEqual(self.req("GET", "/dashboard", cookie=cookie)[0], 200)
        self.assertEqual(self.req("GET", "/login", cookie=cookie)[1]["location"], "/dashboard")
        self.assertEqual(self.req("GET", "/", cookie=cookie)[1]["location"], "/dashboard")
        info = self.session_info(cookie)
        self.assertEqual(info["principal"], "viewer")
        self.assertEqual(set(info["scopes"]), {"cameras:read", "events:read", "health:read", "status:read"})
        self.assertTrue(info["csrf_token"])
        self.assertLessEqual(info["idle_seconds_remaining"], 900)

    def test_static_files_whitelist_and_traversal(self):
        for name, ctype in (("style.css", "text/css"), ("app.js", "text/javascript"), ("login.js", "text/javascript")):
            code, h, _ = self.req("GET", "/static/" + name)
            self.assertEqual(code, 200)
            self.assertTrue(h["content-type"].startswith(ctype))
        for path in ("/static/../ui.py", "/static/..%2fui.py", "/static/%2e%2e/ui.py", "/static/..\\ui.py", "/static//app.js",
                     "/static/app.js?x=1", "/static/app.js#x"):
            self.assertEqual(self.req("GET", path)[0], 400, path)
        for path in ("/static/", "/static/ui.py", "/static/login.html", "/static/dashboard.html", "/static/app.js.map", "/static/nope.css"):
            self.assertEqual(self.req("GET", path)[0], 404, path)

    def test_unknown_routes_and_methods(self):
        self.assertEqual(self.req("GET", "/admin")[0], 404)
        self.assertEqual(self.req("GET", "/api/v1/cameras")[0], 404)  # the token API is a separate listener
        for method in ("PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"):
            code, h, _ = self.req(method, "/login")
            self.assertEqual(code, 405, method)
            self.assertEqual(h["allow"], "GET, POST")
        self.assertEqual(self.req("GET", "/ui/login")[0], 405)
        self.assertEqual(self.req("POST", "/dashboard", body={})[0], 405)
        self.assertEqual(self.req("POST", "/ui/nothing", body={})[0], 404)


class LoginTests(UiBase):
    def test_success_sets_hardened_cookie_and_leaks_nothing(self):
        code, cookie, headers, body = self.login()
        self.assertEqual(code, 200)
        cookie_header = headers["set-cookie"]
        for flag in ("HttpOnly", "SameSite=Strict", "Path=/", "Max-Age=28800"):
            self.assertIn(flag, cookie_header)
        self.assertEqual(json.loads(body), {"ok": True})
        raw = self.created.token
        self.assertNotIn(raw, cookie_header + body.decode())
        self.assertNotIn(raw.split("_", 2)[2], cookie_header + body.decode())
        self.assertNotEqual(cookie, raw)

    def test_all_failures_return_the_identical_response(self):
        revoked = self.tokens.create("revoked")
        self.tokens.revoke(revoked.token_id)
        short = self.tokens.create("short", lifetime_days=1)
        self.clock.advance(86400 + 5)
        unknown = "svt_" + "0" * 12 + "_" + "A" * 43
        attempts = [
            {"token": self.bad_token()}, {"token": unknown}, {"token": "garbage"}, {"token": ""}, {"token": 12345},
            {"token": None}, {"token": ["x"]}, {}, [], "text", {"token": revoked.token}, {"token": short.token},
            {"token": "x" * 200},
        ]
        seen = set()
        for payload in attempts:
            code, headers, body = self.req("POST", "/ui/login", body=json.dumps(payload))
            self.assertEqual(code, 401, payload)
            self.assertNotIn("set-cookie", headers)
            seen.add(body)
        self.assertEqual(seen, {b'{"error": "sign_in_failed"}'})

    def test_cooldown_is_per_token_and_gives_the_same_answer(self):
        other = self.tokens.create("other")
        for _ in range(3):
            self.assertEqual(self.req("POST", "/ui/login", body={"token": self.bad_token()})[0], 401)
        code, _, body = self.req("POST", "/ui/login", body={"token": self.created.token})  # right secret, cooling down
        self.assertEqual((code, body), (401, b'{"error": "sign_in_failed"}'))
        self.assertEqual(self.login(other.token)[0], 200)  # another token is not affected: no IP lockout
        self.clock.advance(121)
        self.assertEqual(self.login()[0], 200)

    def test_failures_are_audited_without_the_token(self):
        self.req("POST", "/ui/login", body={"token": self.bad_token()})
        recent = self.events.recent(5)
        self.assertTrue(any(e.category.value == "authentication" for e in recent))
        self.assertNotIn(self.created.token.split("_", 2)[2], repr([e.to_record() for e in recent]))

    def test_protocol_errors(self):
        self.assertEqual(self.req("POST", "/ui/login", body="{not json")[0], 400)
        self.assertEqual(self.req("POST", "/ui/login", body="[1,2", ctype="application/json")[0], 400)
        self.assertEqual(self.req("POST", "/ui/login", body='{"token": "x"}', ctype="text/plain")[0], 415)
        self.assertEqual(self.req("POST", "/ui/login", body='{"token": "x"}', ctype=None)[0], 415)
        self.assertEqual(self.req("POST", "/ui/login", body="x=1", ctype="application/x-www-form-urlencoded")[0], 415)
        self.assertEqual(self.req("POST", "/ui/login", body=json.dumps({"token": "A" * 5000}))[0], 413)
        self.assertEqual(self.req("POST", "/ui/login", body=b"\xff\xfe")[0], 400)

    def test_error_bodies_are_fixed_codes_without_echo(self):
        for body in ('{"token": "SECRET-ECHO-1"}', "SECRET-ECHO-2"):
            _, _, data = self.req("POST", "/ui/login", body=body)
            self.assertNotIn(b"SECRET-ECHO", data)
        _, _, data = self.req("GET", "/ui/data/cameras/SECRET-ECHO-3/health", cookie=self.signed_in())
        self.assertNotIn(b"SECRET-ECHO", data)

    def test_new_session_on_each_login_and_old_one_destroyed(self):
        first = self.signed_in()
        code, headers, _ = self.req("POST", "/ui/login", body={"token": self.created.token}, cookie=first)
        second = headers["set-cookie"].split(";")[0].split("=", 1)[1]
        self.assertEqual(code, 200)
        self.assertNotEqual(first, second)
        self.assertEqual(self.req("GET", "/ui/session", cookie=first)[0], 401)  # fixation: the old id is dead
        self.assertEqual(self.req("GET", "/ui/session", cookie=second)[0], 200)

    def test_login_is_audited_without_secrets(self):
        self.signed_in()
        rows = self.db.query("SELECT kind, subject, detail FROM lifecycle_records WHERE kind = 'ui_login'")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][1], self.created.token_id)
        self.assertNotIn(self.created.token.split("_", 2)[2], repr(rows))

    def test_nothing_secret_in_logs(self):
        logger = logging.getLogger("securevision")
        records = []

        class Grab(logging.Handler):
            def emit(self, record):
                records.append(record.getMessage())

        handler = Grab(level=logging.DEBUG)
        old_level = logger.level
        logger.addHandler(handler)
        logger.setLevel(logging.DEBUG)
        self.addCleanup(logger.removeHandler, handler)
        self.addCleanup(logger.setLevel, old_level)
        cookie = self.signed_in()
        self.req("POST", "/ui/login", body={"token": self.bad_token()})
        self.req("GET", "/ui/data/events", cookie=cookie)
        self.req("POST", "/ui/logout", cookie=cookie, headers={"X-CSRF-Token": self.session_info(cookie)["csrf_token"]}, body="{}")
        joined = "\n".join(records)
        self.assertTrue(records)
        secret = self.created.token.split("_", 2)[2]
        for needle in (secret, cookie, self.bad_token().split("_", 2)[2]):
            self.assertNotIn(needle, joined)


class OriginHostCsrfTests(UiBase):
    def test_post_requires_same_origin(self):
        body = {"token": self.created.token}
        self.assertEqual(self.req("POST", "/ui/login", body=body, origin=None)[0], 403)
        self.assertEqual(self.req("POST", "/ui/login", body=body, origin="http://evil.example")[0], 403)
        self.assertEqual(self.req("POST", "/ui/login", body=body, origin="null")[0], 403)
        self.assertEqual(self.req("POST", "/ui/login", body=body, origin=f"http://127.0.0.1:{self.port + 1}")[0], 403)
        self.assertEqual(self.req("POST", "/ui/login", body=body, origin=f"https://127.0.0.1:{self.port}")[0], 403)
        self.assertEqual(self.req("POST", "/ui/login", body=body, headers={"Sec-Fetch-Site": "cross-site"})[0], 403)
        self.assertEqual(self.req("POST", "/ui/login", body=body, headers={"Sec-Fetch-Site": "same-site"})[0], 403)
        self.assertEqual(self.req("POST", "/ui/login", body=body, headers={"Sec-Fetch-Site": "same-origin"})[0], 200)
        self.assertEqual(self.req("POST", "/ui/login", body=body, origin=f"http://localhost:{self.port}")[0], 200)

    def test_get_with_foreign_origin_or_cross_site_refused(self):
        cookie = self.signed_in()
        self.assertEqual(self.req("GET", "/ui/data/cameras", cookie=cookie, headers={"Origin": "http://evil.example"})[0], 403)
        self.assertEqual(self.req("GET", "/ui/data/cameras", cookie=cookie, headers={"Sec-Fetch-Site": "cross-site"})[0], 403)
        self.assertEqual(self.req("GET", "/ui/data/cameras", cookie=cookie, headers={"Sec-Fetch-Site": "same-origin"})[0], 200)
        self.assertEqual(self.req("GET", "/login", headers={"Sec-Fetch-Site": "none"})[0], 200)  # typed URL / bookmark

    def test_host_header_validated(self):
        for bad in ("evil.example", f"evil.example:{self.port}", "127.0.0.1", f"127.0.0.1:{self.port + 1}", "", f"0.0.0.0:{self.port}"):
            self.assertEqual(self.req("GET", "/login", host=bad)[0], 400, bad)
            self.assertEqual(self.req("POST", "/ui/login", host=bad, body={"token": "x"})[0], 400, bad)
        self.assertEqual(self.req("GET", "/login", host=f"localhost:{self.port}")[0], 200)
        self.assertEqual(self.req("GET", "/login", host=f"LOCALHOST:{self.port}")[0], 200)

    def test_logout_needs_the_csrf_token(self):
        cookie = self.signed_in()
        csrf = self.session_info(cookie)["csrf_token"]
        for bad in ({}, {"X-CSRF-Token": ""}, {"X-CSRF-Token": "wrong"}, {"X-CSRF-Token": csrf[:-1]}):
            self.assertEqual(self.req("POST", "/ui/logout", cookie=cookie, headers=bad, body="{}")[0], 403)
        self.assertEqual(self.req("GET", "/ui/session", cookie=cookie)[0], 200)  # still signed in
        code, headers, _ = self.req("POST", "/ui/logout", cookie=cookie, headers={"X-CSRF-Token": csrf}, body="{}")
        self.assertEqual(code, 200)
        self.assertIn("Max-Age=0", headers["set-cookie"])
        self.assertIn("HttpOnly", headers["set-cookie"])
        self.assertEqual(self.req("GET", "/ui/session", cookie=cookie)[0], 401)
        self.assertEqual(self.req("GET", "/dashboard", cookie=cookie)[1]["location"], "/login")

    def test_logout_without_a_session_is_idempotent_and_needs_same_origin(self):
        self.assertEqual(self.req("POST", "/ui/logout", body="{}")[0], 200)
        self.assertEqual(self.req("POST", "/ui/logout", body="{}", origin="http://evil.example")[0], 403)
        self.assertEqual(self.req("POST", "/ui/logout", body="{}", origin=None)[0], 403)

    def test_csrf_token_from_another_session_is_refused(self):
        other = self.tokens.create("other")
        mine, theirs = self.signed_in(), self.login(other.token)[1]
        their_csrf = self.session_info(theirs)["csrf_token"]
        self.assertEqual(self.req("POST", "/ui/logout", cookie=mine, headers={"X-CSRF-Token": their_csrf}, body="{}")[0], 403)

    def test_logout_audited(self):
        cookie = self.signed_in()
        self.req("POST", "/ui/logout", cookie=cookie, headers={"X-CSRF-Token": self.session_info(cookie)["csrf_token"]}, body="{}")
        self.assertEqual(self.db.query("SELECT COUNT(*) FROM lifecycle_records WHERE kind = 'ui_logout'"), [(1,)])


class SessionLifetimeTests(UiBase):
    def test_idle_expiry_and_polling_does_not_extend_it(self):
        cookie = self.signed_in()
        for _ in range(4):
            self.clock.advance(200)
            self.assertEqual(self.req("GET", "/ui/data/cameras", cookie=cookie)[0], 200)  # dashboard polling
        self.clock.advance(200)
        self.assertEqual(self.req("GET", "/ui/data/cameras", cookie=cookie)[0], 401)

    def test_user_activity_extends_idle_but_not_absolute(self):
        cookie = self.signed_in()
        for _ in range(10):
            self.clock.advance(800)
            self.assertEqual(self.req("GET", "/ui/session", cookie=cookie, headers={"X-SV-Activity": "1"})[0], 200)
        self.assertGreater(self.session_info(cookie)["idle_seconds_remaining"], 0)
        while True:
            self.clock.advance(800)
            code = self.req("GET", "/ui/session", cookie=cookie, headers={"X-SV-Activity": "1"})[0]
            if code == 401:
                break
            self.assertLess(self.clock.mono - 5000.0, 28800 + 801)  # never lives past the absolute limit

    def test_activity_header_value_must_be_exact(self):
        cookie = self.signed_in()
        self.clock.advance(800)
        self.req("GET", "/ui/session", cookie=cookie, headers={"X-SV-Activity": "yes"})
        self.clock.advance(200)
        self.assertEqual(self.req("GET", "/ui/session", cookie=cookie)[0], 401)

    def test_revoked_token_ends_the_session_immediately(self):
        cookie = self.signed_in()
        self.assertEqual(self.req("GET", "/ui/data/cameras", cookie=cookie)[0], 200)
        self.tokens.revoke(self.created.token_id)
        for path in ("/ui/session", "/ui/data/cameras", "/ui/data/events", "/ui/data/status"):
            self.assertEqual(self.req("GET", path, cookie=cookie)[0], 401, path)
        self.assertEqual(self.req("GET", "/dashboard", cookie=cookie)[1]["location"], "/login")
        self.assertEqual(len(self.sessions), 0)

    def test_expired_token_ends_the_session_immediately(self):
        short = self.tokens.create("short", lifetime_days=1)
        cookie = self.login(short.token)[1]
        self.assertEqual(self.req("GET", "/ui/session", cookie=cookie)[0], 200)
        self.clock.advance(86400 + 1)
        self.sessions._idle = self.sessions._absolute = 10 * 86400  # isolate token expiry from session expiry
        self.assertEqual(self.req("GET", "/ui/session", cookie=cookie)[0], 401)

    def test_other_users_sessions_survive_a_revocation(self):
        other = self.tokens.create("other")
        mine, theirs = self.signed_in(), self.login(other.token)[1]
        self.tokens.revoke(self.created.token_id)
        self.assertEqual(self.req("GET", "/ui/session", cookie=mine)[0], 401)
        self.assertEqual(self.req("GET", "/ui/session", cookie=theirs)[0], 200)

    def test_scope_changes_apply_to_existing_sessions_immediately(self):
        cookie = self.signed_in()
        self.assertEqual(self.req("GET", "/ui/data/events", cookie=cookie)[0], 200)
        self.db.execute("UPDATE auth_tokens SET scopes = ? WHERE token_id = ?", ("cameras:read", self.created.token_id))
        self.assertEqual(self.req("GET", "/ui/data/events", cookie=cookie)[0], 403)


class DataTests(UiBase):
    def test_data_matches_the_api_whitelists(self):
        cookie = self.signed_in()
        code, _, body = self.req("GET", "/ui/data/cameras", cookie=cookie)
        cameras = json.loads(body)
        self.assertEqual(code, 200)
        self.assertEqual(cameras[0]["camera_id"], "lobby-01")
        self.assertNotIn("credential_ref", cameras[0])
        self.assertNotIn("stream_path", cameras[0])
        self.assertNotIn(b"SHOULD-NOT-LEAK", body)
        self.assertEqual(json.loads(self.req("GET", "/ui/data/events", cookie=cookie)[2])[0]["event_id"], "e1")
        health = json.loads(self.req("GET", "/ui/data/cameras/lobby-01/health", cookie=cookie)[2])
        self.assertEqual(health["health"], "degraded")
        st = json.loads(self.req("GET", "/ui/data/status", cookie=cookie)[2])
        self.assertEqual(st["transport"], "tcp_reachability_only")
        self.assertEqual(st["cameras"]["operational"], 0)

    def test_unknown_camera_and_invalid_ids(self):
        cookie = self.signed_in()
        self.assertEqual(self.req("GET", "/ui/data/cameras/ghost-99/health", cookie=cookie)[0], 404)
        for bad in ("UPPER", "a%20b", "-x", "x" * 40, "..", "a.b"):
            self.assertIn(self.req("GET", f"/ui/data/cameras/{bad}/health", cookie=cookie)[0], (400, 404), bad)
        self.assertEqual(self.req("GET", "/ui/data/cameras/lobby-01", cookie=cookie)[0], 404)  # only /health is exposed

    def test_scopes_are_enforced_per_route(self):
        limited = self.tokens.create("limited", ["events:read"])
        cookie = self.login(limited.token)[1]
        self.assertEqual(self.req("GET", "/ui/data/events", cookie=cookie)[0], 200)
        for path in ("/ui/data/cameras", "/ui/data/status", "/ui/data/cameras/lobby-01/health"):
            self.assertEqual(self.req("GET", path, cookie=cookie)[0], 403, path)
        self.assertEqual(self.session_info(cookie)["scopes"], ["events:read"])

    def test_old_tokens_without_status_scope_cannot_read_status(self):
        old = self.tokens.create("old", ["cameras:read", "events:read", "health:read"])
        cookie = self.login(old.token)[1]
        self.assertEqual(self.req("GET", "/ui/data/status", cookie=cookie)[0], 403)

    def test_untrusted_data_is_json_not_markup(self):
        cookie = self.signed_in()
        for path in ("/ui/data/cameras", "/ui/data/events"):
            code, headers, body = self.req("GET", path, cookie=cookie)
            self.assertIn(XSS.encode(), body)  # returned verbatim as data...
            self.assertTrue(headers["content-type"].startswith("application/json"))  # ...never as a document
            self.assertEqual(headers["x-content-type-options"], "nosniff")
            self.assertEqual(headers["content-security-policy"], "default-src 'none'; frame-ancestors 'none'")
        self.assertNotIn(XSS.encode(), self.req("GET", "/dashboard", cookie=cookie)[2])  # pages are static: no data in HTML

    def test_dashboard_is_read_only(self):
        cookie = self.signed_in()
        for path in ("/ui/data/cameras", "/ui/data/events", "/ui/data/status", "/ui/session"):
            self.assertEqual(self.req("POST", path, cookie=cookie, body={})[0], 405, path)
        for method in ("PUT", "DELETE", "PATCH"):
            self.assertEqual(self.req(method, "/ui/data/cameras", cookie=cookie)[0], 405)


class RequestHardeningTests(UiBase):
    def test_get_with_body_refused(self):
        self.assertEqual(self.req("GET", "/login", body="x", headers={"Content-Length": "1"})[0], 400)

    def refused_status(self, *args, **kwargs):
        """Status of a request whose framing is deliberately malformed. The server refuses it without reading the
        body, and on Windows the close can then reset the connection before the client reads the reply. A reset
        (None) is therefore an acceptable way to be refused; a 2xx never is."""
        try:
            return self.req(*args, **kwargs)[0]
        except (ConnectionError, http.client.RemoteDisconnected):
            return None

    def test_transfer_encoding_refused(self):
        self.assertIn(self.refused_status("POST", "/ui/login", body="{}", headers={"Transfer-Encoding": "chunked"}), (400, None))
        self.assertEqual(len(self.sessions), 0)

    def test_query_and_encoded_paths_refused(self):
        for path in ("/login?next=/dashboard", "/ui/data/cameras?limit=5", "/%2e%2e/login", "/ui//session", "/login/.."):
            self.assertEqual(self.req("GET", path)[0], 400, path)

    def test_missing_or_bad_content_length_on_post(self):
        for value in ("abc", "-1", "9999999"):
            code = self.refused_status("POST", "/ui/login", body="{}", headers={"Content-Length": value})
            self.assertIn(code, (400, 413, None), value)
        self.assertEqual(len(self.sessions), 0)

    def test_stalled_connection_is_closed(self):
        sock = socket.create_connection((self.host, self.port), timeout=5)
        sock.sendall(b"GET /login HTTP/1.1\r\nHost: 127.0.0.1\r\n")  # never finishes the headers
        started = time.monotonic()
        data = sock.recv(1024)
        sock.close()
        self.assertEqual(data, b"")
        self.assertLess(time.monotonic() - started, 4.0)


class ConcurrencyTests(UiBase):
    max_concurrent = 1

    def test_saturated_server_answers_503_without_queueing(self):
        holder = socket.create_connection((self.host, self.port), timeout=5)
        try:
            holder.sendall(b"GET /login HTTP/1.1\r\nHost: 127.0.0.1\r\n")  # occupies the only slot
            time.sleep(0.2)
            conn = socket.create_connection((self.host, self.port), timeout=5)
            reply = conn.recv(1024)  # the saturated server answers at once, without reading a request
            conn.close()
        finally:
            holder.close()
        self.assertTrue(reply.startswith(b"HTTP/1.0 503"), reply[:40])

    def test_slot_is_released_afterwards(self):
        for _ in range(5):
            self.assertEqual(self.req("GET", "/login")[0], 200)


class ServerConstructionTests(unittest.TestCase):
    def make_app(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db = Database(Path(tmp.name) / "x.db", create=True)
        self.addCleanup(db.close)
        tokens = TokenService(db, AuthConfig())
        return UiApp(tokens, SessionStore(60, 120), ApiApp(UnconfiguredAuthProvider(), FakeData()), status, 100)

    def test_refuses_non_loopback_and_bad_ports(self):
        app = self.make_app()
        for host in ("0.0.0.0", "::", "192.168.1.5", "8.8.8.8", "localhost", "", "example.org"):
            with self.assertRaises(ApiError, msg=host):
                UiServer(host, 8444, app)
        for port in (80, 1023, 65536, -1):
            with self.assertRaises(ApiError, msg=port):
                UiServer("127.0.0.1", port, app)

    def test_missing_asset_fails_closed(self):
        from securevision.ui import UiError
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db = Database(Path(tmp.name) / "x.db", create=True)
        self.addCleanup(db.close)
        with self.assertRaises(UiError):
            UiApp(TokenService(db, AuthConfig()), SessionStore(60, 120), ApiApp(UnconfiguredAuthProvider(), FakeData()), status, 100,
                  static_dir=Path(tmp.name))


if __name__ == "__main__":
    unittest.main()
