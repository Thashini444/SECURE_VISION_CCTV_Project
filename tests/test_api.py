import http.client
import ipaddress
import json
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

from securevision.api import ApiApp, ApiError, ApiServer, TestTokenAuthProvider, UnconfiguredAuthProvider, _parse_bearer
from securevision.cameras import CameraRegistry
from securevision.config import HealthPolicyConfig
from securevision.connection import ConnectionResult, ConnectionStatus, SessionState
from securevision.datasource import ControllerDataSource
from securevision.events import EventStore
from securevision.health import CameraHealthMonitor

NET = (ipaddress.ip_network("192.168.10.0/24"),)
TS = "2026-12-18T08:00:00+00:00"
READ_TOKEN = "test-token-reader-0123456789abcdef"
NOSCOPE_TOKEN = "test-token-noscope-0123456789abcdef"
HEALTH_ONLY_TOKEN = "test-token-health-0123456789abcdef"
SECRET_REF = "lobby-01-admin"
PASSWORD = "PW-API-SECRET-7731"


def auth_provider():
    return TestTokenAuthProvider({
        READ_TOKEN: ("test-reader", frozenset({"cameras:read", "health:read", "events:read"})),
        HEALTH_ONLY_TOKEN: ("test-health", frozenset({"health:read"})),
        NOSCOPE_TOKEN: ("test-noscope", frozenset()),
    })


class Harness(unittest.TestCase):
    """Starts a real loopback server with real registry, monitor and store behind it."""

    request_timeout = 5.0
    max_concurrent = 8

    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        root = Path(cls._tmp.name)
        registry = CameraRegistry(NET, clock=lambda: TS)
        registry.add({
            "camera_id": "lobby-01", "display_name": "Lobby entrance", "ip": "192.168.10.21", "port": 554,
            "stream_path": "/Streaming/Channels/101", "manufacturer": "ExampleCorp", "model": "DC-2100",
            "credential_ref": SECRET_REF, "enabled": True,
        })
        store = EventStore(root / "events", max_records_per_file=50, backup_files=1)
        monitor = CameraHealthMonitor(registry, _NullManager(), store, HealthPolicyConfig(), utc=lambda: TS)
        cls.registry, cls.store, cls.monitor = registry, store, monitor
        cls.data = ControllerDataSource(registry, monitor, store)
        cls.server = ApiServer("127.0.0.1", 0, auth_provider(), cls.data,
                               request_timeout_seconds=cls.request_timeout, max_concurrent=cls.max_concurrent)
        cls.server.start()
        cls.host, cls.port = cls.server.address

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls._tmp.cleanup()

    def request(self, method="GET", path="/api/v1/cameras", headers=None, body=None, host=None):
        conn = http.client.HTTPConnection(self.host, self.port, timeout=5)
        h = {"Host": host if host is not None else f"127.0.0.1:{self.port}"}
        if headers is not None:
            h.update(headers)
        if headers is not None and headers.get("__omit_host"):
            h.pop("Host", None)
            h.pop("__omit_host", None)
        conn.request(method, path, body=body, headers=h)
        resp = conn.getresponse()
        data = resp.read()
        result = (resp.status, dict(resp.getheaders()), data)
        conn.close()
        return result

    def auth(self, token=READ_TOKEN, **extra):
        return {"Authorization": f"Bearer {token}", **extra}


class _NullManager:
    def connect(self, camera_id):
        return ConnectionResult(camera_id, ConnectionStatus.DISABLED, SessionState.DISCONNECTED, 0, "x", "x")


class AuthenticationTests(Harness):
    def test_no_credentials_is_refused_with_challenge(self):
        status, headers, body = self.request()
        self.assertEqual(status, 401)
        self.assertEqual(headers.get("WWW-Authenticate"), "Bearer")
        self.assertEqual(json.loads(body), {"error": "unauthorized"})

    def test_malformed_authorization_headers_refused(self):
        bad = [
            f"bearer {READ_TOKEN}",          # wrong scheme case
            f"Bearer  {READ_TOKEN}",         # double space
            f"Basic {READ_TOKEN}",
            "Bearer short",
            f"Bearer {READ_TOKEN} extra",
            "Bearer ",
            f"Token {READ_TOKEN}",
        ]
        for value in bad:
            with self.subTest(value=value[:20]):
                status, _, _ = self.request(headers={"Authorization": value})
                self.assertEqual(status, 401)

    def test_wrong_token_refused(self):
        status, _, _ = self.request(headers=self.auth("test-token-wrong-0123456789abcdef"))
        self.assertEqual(status, 401)

    def test_token_in_query_string_is_not_accepted(self):
        status, _, _ = self.request(path=f"/api/v1/cameras?access_token={READ_TOKEN}")
        self.assertEqual(status, 400, "query strings are refused outright, so tokens cannot travel in URLs")

    def test_unauthenticated_requests_cannot_discover_routes(self):
        status, _, _ = self.request(path="/api/v1/does-not-exist")
        self.assertEqual(status, 401, "authentication precedes routing, so unknown paths reveal nothing")

    def test_valid_token_without_scope_is_forbidden(self):
        status, _, body = self.request(headers=self.auth(NOSCOPE_TOKEN))
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(body), {"error": "forbidden"})

    def test_scope_is_enforced_per_route(self):
        self.assertEqual(self.request(headers=self.auth(HEALTH_ONLY_TOKEN), path="/api/v1/cameras")[0], 403)
        self.assertEqual(self.request(headers=self.auth(HEALTH_ONLY_TOKEN), path="/api/v1/cameras/lobby-01/health")[0], 200)

    def test_unconfigured_provider_denies_everything(self):
        app = ApiApp(UnconfiguredAuthProvider(), self.data)
        self.assertIsNone(app.authenticate(READ_TOKEN))

    def test_failing_provider_denies_rather_than_allows(self):
        class Broken:
            def authenticate(self, token):
                raise RuntimeError("provider down")

        app = ApiApp(Broken(), self.data)
        self.assertIsNone(app.authenticate(READ_TOKEN))

    def test_test_provider_stores_digests_not_tokens(self):
        provider = auth_provider()
        for stored, _ in provider._entries:
            self.assertEqual(len(stored), 32)
            self.assertNotIn(READ_TOKEN.encode(), stored)

    def test_bearer_parser_is_strict(self):
        self.assertEqual(_parse_bearer(f"Bearer {READ_TOKEN}"), READ_TOKEN)
        self.assertIsNone(_parse_bearer(None))
        self.assertIsNone(_parse_bearer("Bearer " + "a" * 300))


class ReadOnlyDataTests(Harness):
    def test_camera_list_is_served_to_authorised_reader(self):
        status, _, body = self.request(headers=self.auth())
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertEqual(data[0]["camera_id"], "lobby-01")
        self.assertEqual(data[0]["endpoint"], "192.168.10.21:554")

    def test_responses_never_contain_credential_references_or_stream_paths(self):
        for path in ("/api/v1/cameras", "/api/v1/cameras/lobby-01", "/api/v1/cameras/lobby-01/health"):
            with self.subTest(path=path):
                _, _, body = self.request(headers=self.auth(), path=path)
                text = body.decode("utf-8")
                self.assertNotIn(SECRET_REF, text)
                self.assertNotIn("credential", text.lower())
                self.assertNotIn("Streaming", text)
                self.assertNotIn(PASSWORD, text)

    def test_single_camera_and_health(self):
        status, _, body = self.request(headers=self.auth(), path="/api/v1/cameras/lobby-01")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["display_name"], "Lobby entrance")
        status, _, body = self.request(headers=self.auth(), path="/api/v1/cameras/lobby-01/health")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["health"], "unknown")

    def test_unknown_camera_returns_not_found(self):
        self.assertEqual(self.request(headers=self.auth(), path="/api/v1/cameras/nobody")[0], 404)
        self.assertEqual(self.request(headers=self.auth(), path="/api/v1/cameras/nobody/health")[0], 404)

    def test_malformed_camera_identifier_returns_not_found_not_crash(self):
        for path in ("/api/v1/cameras/UPPER", "/api/v1/cameras/-x", "/api/v1/cameras/a.b/health"):
            with self.subTest(path=path):
                self.assertEqual(self.request(headers=self.auth(), path=path)[0], 404)

    def test_events_endpoint_returns_bounded_list(self):
        status, _, body = self.request(headers=self.auth(), path="/api/v1/events")
        self.assertEqual(status, 200)
        self.assertIsInstance(json.loads(body), list)

    def test_no_write_or_configuration_routes_exist(self):
        for path in ("/api/v1/cameras/lobby-01/config", "/api/v1/settings", "/api/v1/cameras/lobby-01/disable"):
            with self.subTest(path=path):
                self.assertEqual(self.request(headers=self.auth(), path=path)[0], 404)


class MethodAndBrowserDefenceTests(Harness):
    def test_write_methods_refused(self):
        for method in ("POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
            with self.subTest(method=method):
                status, headers, _ = self.request(method=method, headers=self.auth(), path="/api/v1/cameras/lobby-01")
                self.assertEqual(status, 405)
                self.assertEqual(headers.get("Allow"), "GET")

    def test_no_cors_headers_ever(self):
        status, headers, _ = self.request(method="OPTIONS", headers={"Origin": "https://evil.example"}, path="/api/v1/cameras")
        self.assertNotIn("Access-Control-Allow-Origin", headers)
        status, headers, _ = self.request(headers=self.auth(**{"Origin": "https://evil.example"}))
        self.assertEqual(status, 403)
        self.assertNotIn("Access-Control-Allow-Origin", headers)

    def test_browser_origin_refused_even_with_valid_token(self):
        status, _, body = self.request(headers=self.auth(**{"Origin": "http://127.0.0.1:%d" % self.port}))
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(body)["error"], "browser_request_refused")

    def test_cross_site_fetch_metadata_refused(self):
        status, _, _ = self.request(headers=self.auth(**{"Sec-Fetch-Site": "cross-site"}))
        self.assertEqual(status, 403)

    def test_same_origin_fetch_metadata_none_is_accepted(self):
        status, _, _ = self.request(headers=self.auth(**{"Sec-Fetch-Site": "none"}))
        self.assertEqual(status, 200)

    def test_security_headers_present_on_success(self):
        _, headers, _ = self.request(headers=self.auth())
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(headers.get("Content-Security-Policy"), "default-src 'none'")
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")


class HostAndRequestShapeTests(Harness):
    def test_dns_rebinding_host_refused(self):
        status, _, body = self.request(headers=self.auth(), host="evil.example")
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(body)["error"], "invalid_host")

    def test_wrong_port_host_refused(self):
        self.assertEqual(self.request(headers=self.auth(), host=f"127.0.0.1:{self.port + 1}")[0], 400)

    def test_localhost_host_accepted(self):
        self.assertEqual(self.request(headers=self.auth(), host=f"localhost:{self.port}")[0], 200)

    def test_missing_host_refused(self):
        # http.client always adds a Host header, so send the request over a raw socket with none.
        sock = socket.create_connection((self.host, self.port), timeout=5)
        try:
            sock.sendall(f"GET /api/v1/cameras HTTP/1.1\r\nAuthorization: Bearer {READ_TOKEN}\r\n\r\n".encode("ascii"))
            reply = sock.recv(4096)
        finally:
            sock.close()
        self.assertTrue(reply.startswith(b"HTTP/1.0 400") or reply.startswith(b"HTTP/1.1 400"), reply[:40])

    def test_request_body_refused(self):
        self.assertEqual(self.request(headers=self.auth(**{"Content-Length": "5"}), body=b"hello")[0], 400)

    def test_chunked_body_refused(self):
        self.assertEqual(self.request(headers=self.auth(**{"Transfer-Encoding": "chunked"}))[0], 400)

    def test_query_string_refused(self):
        self.assertEqual(self.request(headers=self.auth(), path="/api/v1/cameras?x=1")[0], 400)

    def test_path_tricks_refused(self):
        for path in ("/api/v1/cameras/..%2Fsecret", "/api/v1/../cameras", "/api/v1//cameras", "/api/v1/cameras%00"):
            with self.subTest(path=path):
                self.assertEqual(self.request(headers=self.auth(), path=path)[0], 400)

    def test_safe_error_body_for_internal_failure(self):
        class Exploding:
            def list_cameras(self):
                raise RuntimeError(f"db password {PASSWORD}")

            def get_camera(self, camera_id):
                return None

            def get_health(self, camera_id):
                return None

            def list_events(self, limit):
                return []

        server = ApiServer("127.0.0.1", 0, auth_provider(), Exploding())
        server.start()
        try:
            host, port = server.address
            conn = http.client.HTTPConnection(host, port, timeout=5)
            conn.request("GET", "/api/v1/cameras", headers={"Host": f"127.0.0.1:{port}", "Authorization": f"Bearer {READ_TOKEN}"})
            resp = conn.getresponse()
            body = resp.read().decode("utf-8")
            conn.close()
        finally:
            server.stop()
        self.assertEqual(resp.status, 500)
        self.assertEqual(json.loads(body), {"error": "internal_error"})
        self.assertNotIn(PASSWORD, body)
        self.assertNotIn("Traceback", body)


class ServerLimitTests(unittest.TestCase):
    def test_non_loopback_bind_refused(self):
        data = ControllerEmpty()
        for host in ("0.0.0.0", "::", "192.168.10.5", "10.0.0.1", "8.8.8.8"):
            with self.subTest(host=host), self.assertRaises(ApiError):
                ApiServer(host, 0, auth_provider(), data)

    def test_hostname_bind_refused(self):
        with self.assertRaises(ApiError):
            ApiServer("localhost", 0, auth_provider(), ControllerEmpty())

    def test_privileged_or_out_of_range_port_refused(self):
        for port in (1, 80, 1023, 70000):
            with self.subTest(port=port), self.assertRaises(ApiError):
                ApiServer("127.0.0.1", port, auth_provider(), ControllerEmpty())

    def test_request_timeout_closes_stalled_connection(self):
        server = ApiServer("127.0.0.1", 0, auth_provider(), ControllerEmpty(), request_timeout_seconds=0.5)
        server.start()
        try:
            host, port = server.address
            sock = socket.create_connection((host, port), timeout=5)
            sock.sendall(b"GET /api/v1/cameras HTTP/1.1\r\nHost: 127.0.0.1\r\n")  # never finishes the headers
            started = time.monotonic()
            data = sock.recv(1024)
            elapsed = time.monotonic() - started
            sock.close()
        finally:
            server.stop()
        self.assertEqual(data, b"", "server must close a stalled connection")
        self.assertLess(elapsed, 4.0)

    def test_saturated_server_answers_503_without_queueing(self):
        server = ApiServer("127.0.0.1", 0, auth_provider(), ControllerEmpty(), request_timeout_seconds=5.0, max_concurrent=1)
        server.start()
        holder = None
        try:
            host, port = server.address
            holder = socket.create_connection((host, port), timeout=5)
            holder.sendall(b"GET /api/v1/cameras HTTP/1.1\r\nHost: 127.0.0.1\r\n")  # occupies the only slot
            time.sleep(0.2)
            conn = socket.create_connection((host, port), timeout=5)
            # The saturated server answers 503 immediately, without reading the request. Do not send one first:
            # if the server closes with unread request bytes, Windows resets the connection (WinError 10053)
            # and discards the 503 before the client can read it, which made this test flaky.
            reply = conn.recv(1024)
            conn.close()
        finally:
            if holder is not None:
                holder.close()
            server.stop()
        self.assertTrue(reply.startswith(b"HTTP/1.0 503"), reply[:40])

    def test_server_start_twice_refused(self):
        server = ApiServer("127.0.0.1", 0, auth_provider(), ControllerEmpty())
        server.start()
        try:
            with self.assertRaises(ApiError):
                server.start()
        finally:
            server.stop()


class ControllerEmpty:
    def list_cameras(self):
        return []

    def get_camera(self, camera_id):
        return None

    def get_health(self, camera_id):
        return None

    def list_events(self, limit):
        return []


if __name__ == "__main__":
    unittest.main()
