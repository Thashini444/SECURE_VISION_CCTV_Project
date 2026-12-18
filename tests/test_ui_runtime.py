import http.client
import json
import socket
import tempfile
import unittest
from pathlib import Path

from securevision.config import ConfigError, parse_config
from securevision.doctor import run_checks
from securevision.runtime import RuntimeFailure, read_status
from tests import test_runtime as tr

COOKIE = "sv_session"


def free_port():
    return tr.free_port()


class UiRuntimeBase(tr.RuntimeBase):
    ui_enabled = True

    def setUp(self):
        super().setUp()
        self.ui_port = free_port()
        while self.ui_port == self.port:
            self.ui_port = free_port()
        self.config = self.make_config(ui={"enabled": self.ui_enabled, "listen_port": self.ui_port})
        self.init_db()

    def ui(self, method="GET", path="/login", headers=None, body=None, port=None):
        port = port or self.ui_port
        h = {"Host": f"127.0.0.1:{port}"}
        if method == "POST":
            h.update({"Origin": f"http://127.0.0.1:{port}", "Content-Type": "application/json"})
        h.update(headers or {})
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request(method, path, body=json.dumps(body) if body is not None else None, headers=h)
            resp = conn.getresponse()
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
        finally:
            conn.close()

    def sign_in(self, rt, name="viewer", scopes=None):
        created = rt.tokens.create(name, scopes)
        status, headers, _ = self.ui("POST", "/ui/login", body={"token": created.token})
        self.assertEqual(status, 200)
        cookie = headers["set-cookie"].split(";")[0].split("=", 1)[1]
        return created, {"Cookie": f"{COOKIE}={cookie}"}

    def listening(self, port):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return True
        except OSError:
            return False


class UiEnabledTests(UiRuntimeBase):
    def test_start_serve_and_stop(self):
        rt = self.runtime()
        rt.start()
        self.assertEqual(rt.ui_address, ("127.0.0.1", self.ui_port))
        self.assertEqual(read_status(self.state_dir()).ui_port, self.ui_port)
        self.assertEqual(self.ui("GET", "/login")[0], 200)
        _, auth = self.sign_in(rt)
        status, _, body = self.ui("GET", "/ui/data/status", headers=auth)
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertEqual(data["transport"], "tcp_reachability_only")
        self.assertEqual(data["cameras"]["operational"], 0)
        self.assertEqual(data["events"]["chain_mode"], "chain")
        self.assertTrue(data["events"]["last_verification"]["ok"])
        rt.stop()
        self.assertFalse(self.listening(self.ui_port))
        self.assertFalse(self.listening(self.port))
        self.assertIsNone(rt.ui_address)

    def test_listeners_are_loopback_only(self):
        rt = self.runtime()
        rt.start()
        self.assertEqual(rt.ui_address[0], "127.0.0.1")
        self.assertEqual(rt.api_address[0], "127.0.0.1")
        with socket.socket() as probe:  # the UI port is not reachable on a non-loopback address of this host
            for addr in {a[4][0] for a in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)}:
                if not addr.startswith("127."):
                    probe.settimeout(0.5)
                    self.assertNotEqual(probe.connect_ex((addr, self.ui_port)), 0, addr)

    def test_existing_api_is_unchanged_and_still_refuses_browsers(self):
        rt = self.runtime()
        rt.start()
        created = rt.tokens.create("api-client")
        host, port = rt.api_address

        def api(headers):
            conn = http.client.HTTPConnection(host, port, timeout=5)
            h = {"Host": f"127.0.0.1:{port}", "Authorization": f"Bearer {created.token}"}
            h.update(headers)
            conn.request("GET", "/api/v1/cameras", headers=h)
            resp = conn.getresponse()
            body = resp.read()
            conn.close()
            return resp.status, body

        self.assertEqual(api({})[0], 200)  # token API still works
        status, body = api({"Origin": f"http://127.0.0.1:{self.ui_port}"})
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(body), {"error": "browser_request_refused"})
        self.assertEqual(api({"Sec-Fetch-Site": "same-origin"})[0], 403)
        self.assertEqual(self.ui("GET", "/api/v1/cameras")[0], 404)  # the API is not served on the UI port
        self.assertEqual(self.ui("GET", "/ui/data/cameras")[0], 401)

    def test_ui_sessions_do_not_work_as_api_credentials(self):
        rt = self.runtime()
        rt.start()
        _, auth = self.sign_in(rt)
        host, port = rt.api_address
        conn = http.client.HTTPConnection(host, port, timeout=5)
        conn.request("GET", "/api/v1/cameras", headers={"Host": f"127.0.0.1:{port}", **auth})
        self.assertEqual(conn.getresponse().status, 401)
        conn.close()

    def test_restart_logs_everyone_out(self):
        rt = self.runtime()
        rt.start()
        _, auth = self.sign_in(rt)
        self.assertEqual(self.ui("GET", "/ui/session", headers=auth)[0], 200)
        rt.stop()
        rt2 = self.runtime()
        rt2.start()
        self.assertEqual(self.ui("GET", "/ui/session", headers=auth)[0], 401)  # the old cookie is worthless
        self.assertEqual(self.ui("GET", "/dashboard", headers=auth)[1]["location"], "/login")

    def test_token_revoked_in_the_cli_database_ends_the_session(self):
        rt = self.runtime()
        rt.start()
        created, auth = self.sign_in(rt)
        self.assertEqual(self.ui("GET", "/ui/data/cameras", headers=auth)[0], 200)
        rt.tokens.revoke(created.token_id)
        self.assertEqual(self.ui("GET", "/ui/data/cameras", headers=auth)[0], 401)

    def test_login_and_logout_recorded_in_lifecycle(self):
        rt = self.runtime()
        rt.start()
        created, auth = self.sign_in(rt)
        csrf = json.loads(self.ui("GET", "/ui/session", headers=auth)[2])["csrf_token"]
        self.assertEqual(self.ui("POST", "/ui/logout", headers={**auth, "X-CSRF-Token": csrf}, body={})[0], 200)
        rt.stop()
        from securevision.db import Database
        db = Database(self.db_path, readonly=True)
        self.addCleanup(db.close)
        kinds = [r[0] for r in db.query("SELECT kind FROM lifecycle_records ORDER BY seq")]
        for kind in ("runtime_started", "ui_login", "ui_logout", "runtime_stopped"):
            self.assertIn(kind, kinds)

    def test_health_state_appears_in_dashboard_data(self):
        from securevision.cameras import CameraRegistry
        registry = CameraRegistry.load(self.root / "data" / "cameras.json", self.config.cameras.allowed_networks)
        registry.add(tr.CAMERA)
        registry.save(self.root / "data" / "cameras.json")
        rt = self.runtime()
        rt.start()
        _, auth = self.sign_in(rt)
        cameras = json.loads(self.ui("GET", "/ui/data/cameras", headers=auth)[2])
        self.assertEqual([c["camera_id"] for c in cameras], ["lobby-01"])
        self.assertNotIn("credential_ref", cameras[0])
        self.assertEqual(self.ui("GET", "/ui/data/cameras/lobby-01/health", headers=auth)[0], 200)
        data = json.loads(self.ui("GET", "/ui/data/status", headers=auth)[2])
        self.assertEqual(data["cameras"]["total"], 1)
        self.assertEqual(data["cameras"]["operational"], 0)  # TCP reachability can never make a camera operational

    def test_ui_port_conflict_unwinds_everything(self):
        import socket as s
        with s.socket() as blocker:
            blocker.bind(("127.0.0.1", self.ui_port))
            blocker.listen(1)
            rt = self.runtime()
            with self.assertRaises(RuntimeFailure) as ctx:
                rt.start()
            self.assertIn("UI", str(ctx.exception))
        self.assertFalse(self.listening(self.port))  # the API that had already started was stopped again
        self.assertEqual(read_status(self.state_dir()).state, "stopped")
        self.db_path.rename(self.db_path.with_suffix(".moved"))  # fails on Windows if the DB handle leaked


class UiDisabledTests(UiRuntimeBase):
    ui_enabled = False

    def test_disabled_by_default_in_config(self):
        self.assertFalse(parse_config({}).ui.enabled)
        self.assertEqual(parse_config({}).ui.listen_port, 8444)
        self.assertEqual((parse_config({}).ui.session_idle_minutes, parse_config({}).ui.session_absolute_hours), (15, 8))

    def test_nothing_listens_when_disabled(self):
        rt = self.runtime()
        rt.start()
        self.assertIsNone(rt.ui_address)
        self.assertFalse(self.listening(self.ui_port))
        self.assertTrue(self.listening(self.port))  # the API itself is unaffected
        self.assertEqual(read_status(self.state_dir()).ui_port, 0)

    def test_omitted_ui_section_means_disabled(self):
        config = parse_config({"server": {"listen_port": self.port}, "cameras": {"allowed_networks": ["192.168.10.0/24"]},
                               "health": {"poll_interval_seconds": 3600.0}, "database": {"event_integrity": "chain"}})
        rt = self.runtime(config)
        rt.start()
        self.assertIsNone(rt.ui_address)


class UiConfigTests(unittest.TestCase):
    def test_valid(self):
        cfg = parse_config({"ui": {"enabled": True, "listen_port": 9000, "session_idle_minutes": 5, "session_absolute_hours": 2, "max_sessions": 4}})
        self.assertEqual((cfg.ui.enabled, cfg.ui.listen_port, cfg.ui.session_idle_minutes, cfg.ui.session_absolute_hours, cfg.ui.max_sessions),
                         (True, 9000, 5, 2, 4))

    def test_invalid_values_rejected(self):
        bad = [
            {"enabled": "yes"}, {"enabled": 1}, {"listen_port": 80}, {"listen_port": 70000}, {"listen_port": True},
            {"listen_port": "8444"}, {"session_idle_minutes": 0}, {"session_idle_minutes": 121}, {"session_absolute_hours": 0},
            {"session_absolute_hours": 25}, {"session_idle_minutes": 120, "session_absolute_hours": 1}, {"max_sessions": 0},
            {"max_sessions": 65}, {"listen_host": "0.0.0.0"}, {"bind": "0.0.0.0"}, {"unknown": 1},
        ]
        for ui in bad:
            with self.assertRaises(ConfigError, msg=ui):
                parse_config({"ui": ui})

    def test_ui_port_must_differ_from_api_port_when_enabled(self):
        with self.assertRaises(ConfigError):
            parse_config({"server": {"listen_port": 9000}, "ui": {"enabled": True, "listen_port": 9000}})
        parse_config({"server": {"listen_port": 8444}, "ui": {"enabled": False}})  # a disabled UI cannot conflict

    def test_ui_has_no_host_setting(self):
        with self.assertRaises(ConfigError):
            parse_config({"ui": {"listen_host": "127.0.0.1"}})

    def test_runtime_refuses_non_loopback_even_with_ui_enabled(self):
        cfg = parse_config({"server": {"listen_host": "192.168.10.5", "allow_lan_bind": True, "listen_port": free_port()},
                            "ui": {"enabled": True, "listen_port": free_port()}, "database": {"event_integrity": "chain"}})
        with tempfile.TemporaryDirectory() as tmp:
            from securevision.runtime import Runtime
            with self.assertRaises(RuntimeFailure):
                Runtime(cfg, Path(tmp)).start()


class UiDoctorTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.project = Path(self._tmp.name)
        (self.project / "config").mkdir()

    def checks(self, text):
        path = self.project / "config" / "c.toml"
        path.write_text(text, encoding="utf-8")
        return {r.name: r for r in run_checks(path, self.project)}

    def test_disabled_and_enabled(self):
        off = self.checks("")["ui_config"]
        self.assertTrue(off.passed)
        self.assertIn("disabled", off.detail)
        on = self.checks("[ui]\nenabled = true\n")["ui_config"]
        self.assertTrue(on.passed)
        self.assertIn("no TLS", on.detail)

    def test_enabled_with_lan_bind_fails(self):
        res = self.checks('[server]\nlisten_host = "192.168.10.5"\nallow_lan_bind = true\n[ui]\nenabled = true\n')
        self.assertFalse(res["ui_config"].passed)


if __name__ == "__main__":
    unittest.main()
