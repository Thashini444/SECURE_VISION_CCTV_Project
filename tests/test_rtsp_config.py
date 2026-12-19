import json
import tempfile
import unittest
from pathlib import Path

from securevision.config import ConfigError, parse_config
from securevision.connection import TcpReachabilityTransport
from securevision.doctor import run_checks
from securevision.rtsp import RtspTransport
from tests import test_runtime as tr
from tests import test_ui_runtime as uir


class RtspConfigTests(unittest.TestCase):
    def test_defaults_keep_tcp_only_and_basic_off(self):
        cfg = parse_config({})
        self.assertEqual(cfg.cameras.transport, "tcp")
        self.assertFalse(cfg.cameras.rtsp_allow_basic_auth)

    def test_valid_rtsp(self):
        cfg = parse_config({"cameras": {"transport": "rtsp"}})
        self.assertEqual((cfg.cameras.transport, cfg.cameras.rtsp_allow_basic_auth), ("rtsp", False))
        cfg = parse_config({"cameras": {"transport": "rtsp", "rtsp_allow_basic_auth": True}})
        self.assertTrue(cfg.cameras.rtsp_allow_basic_auth)

    def test_invalid_values_rejected(self):
        for cameras in (
            {"transport": "onvif"}, {"transport": "RTSP"}, {"transport": 1}, {"transport": ""}, {"transport": None},
            {"transport": "rtsp", "rtsp_allow_basic_auth": "yes"}, {"transport": "rtsp", "rtsp_allow_basic_auth": 1},
            {"rtsp_allow_basic_auth": True},  # Basic needs the rtsp transport
            {"transport": "tcp", "rtsp_allow_basic_auth": True},
        ):
            with self.assertRaises(ConfigError, msg=cameras):
                parse_config({"cameras": cameras})

    def test_no_password_or_digest_settings_exist(self):
        for key in ("password", "rtsp_password", "digest", "rtsp_allow_digest_auth", "username", "rtsp_url"):
            with self.assertRaises(ConfigError, msg=key):
                parse_config({"cameras": {"transport": "rtsp", key: "x"}})

    def test_media_verification_is_off_by_default_and_opt_in(self):
        self.assertFalse(parse_config({}).cameras.rtsp_verify_media)
        self.assertFalse(parse_config({"cameras": {"transport": "rtsp"}}).cameras.rtsp_verify_media)
        self.assertTrue(parse_config({"cameras": {"transport": "rtsp", "rtsp_verify_media": True}}).cameras.rtsp_verify_media)

    def test_media_verification_validation(self):
        for cameras in ({"rtsp_verify_media": True}, {"transport": "tcp", "rtsp_verify_media": True},
                        {"transport": "rtsp", "rtsp_verify_media": "yes"}, {"transport": "rtsp", "rtsp_verify_media": 1}):
            with self.assertRaises(ConfigError, msg=cameras):
                parse_config({"cameras": cameras})

    def test_no_recording_or_frame_storage_settings_exist(self):
        for key in ("rtsp_record", "rtsp_save_frames", "frame_dir", "rtsp_udp", "rtsp_transport_udp"):
            with self.assertRaises(ConfigError, msg=key):
                parse_config({"cameras": {"transport": "rtsp", key: "x"}})

    def test_example_config_is_safe_and_valid(self):
        import tomllib

        path = Path(__file__).resolve().parent.parent / "config" / "securevision.example.toml"
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
        cfg = parse_config(raw)
        self.assertEqual(cfg.cameras.transport, "tcp")
        self.assertFalse(cfg.cameras.rtsp_allow_basic_auth)
        self.assertFalse(cfg.cameras.rtsp_verify_media)


class RtspDoctorTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.project = Path(self._tmp.name)
        (self.project / "config").mkdir()

    def check(self, text):
        path = self.project / "config" / "c.toml"
        path.write_text(text, encoding="utf-8")
        return {r.name: r for r in run_checks(path, self.project)}["camera_transport"]

    def test_default(self):
        r = self.check("")
        self.assertTrue(r.passed)
        self.assertIn("TCP reachability only", r.detail)

    def test_rtsp_without_basic(self):
        r = self.check('[cameras]\ntransport = "rtsp"\nallowed_networks = ["192.168.10.0/24"]\n')
        self.assertTrue(r.passed)
        self.assertIn("OPTIONS/DESCRIBE", r.detail)
        self.assertIn("Basic auth off", r.detail)
        self.assertIn("Digest not implemented", r.detail)

    def test_rtsp_with_basic_warns_about_cleartext(self):
        r = self.check('[cameras]\ntransport = "rtsp"\nrtsp_allow_basic_auth = true\nallowed_networks = ["192.168.10.0/24"]\n')
        self.assertTrue(r.passed)
        self.assertIn("ENABLED", r.detail)
        self.assertIn("clear", r.detail)

    def test_media_verification_is_described(self):
        off = self.check('[cameras]\ntransport = "rtsp"\nallowed_networks = ["192.168.10.0/24"]\n')
        self.assertIn("media verification off", off.detail)
        self.assertIn("never operational", off.detail)
        on = self.check('[cameras]\ntransport = "rtsp"\nrtsp_verify_media = true\nallowed_networks = ["192.168.10.0/24"]\n')
        self.assertTrue(on.passed)
        self.assertIn("media verification ON", on.detail)
        self.assertIn("SETUP/PLAY/TEARDOWN", on.detail)
        self.assertIn("not decoded or kept", on.detail)

    def test_media_verification_without_rtsp_fails_config(self):
        path = self.project / "config" / "c.toml"
        path.write_text("[cameras]\nrtsp_verify_media = true\n", encoding="utf-8")
        results = {r.name: r for r in run_checks(path, self.project)}
        self.assertFalse(results["config_valid"].passed)

    def test_basic_without_rtsp_fails_config(self):
        path = self.project / "config" / "c.toml"
        path.write_text("[cameras]\nrtsp_allow_basic_auth = true\n", encoding="utf-8")
        results = {r.name: r for r in run_checks(path, self.project)}
        self.assertFalse(results["config_valid"].passed)


class RtspRuntimeWiringTests(tr.RuntimeBase):
    def setUp(self):
        super().setUp()
        self.init_db()

    def transport_of(self, rt):
        return rt.monitor._manager._transport

    def test_default_runtime_uses_tcp_only(self):
        rt = self.runtime(transport=None)
        rt.start()
        self.assertIsInstance(self.transport_of(rt), TcpReachabilityTransport)
        self.assertNotIsInstance(self.transport_of(rt), RtspTransport)

    def test_rtsp_config_selects_the_rtsp_transport(self):
        cfg = self.make_config(cameras={"allowed_networks": ["192.168.10.0/24"], "transport": "rtsp"})
        rt = self.runtime(cfg, transport=None)
        rt.start()
        transport = self.transport_of(rt)
        self.assertIsInstance(transport, RtspTransport)
        self.assertFalse(transport._allow_basic)

    def test_basic_flag_reaches_the_transport(self):
        cfg = self.make_config(cameras={"allowed_networks": ["192.168.10.0/24"], "transport": "rtsp", "rtsp_allow_basic_auth": True})
        rt = self.runtime(cfg, transport=None)
        rt.start()
        self.assertTrue(self.transport_of(rt)._allow_basic)

    def test_verify_media_flag_reaches_the_transport(self):
        for flag in (False, True):
            with self.subTest(flag):
                cfg = self.make_config(cameras={"allowed_networks": ["192.168.10.0/24"], "transport": "rtsp", "rtsp_verify_media": flag})
                rt = self.runtime(cfg, transport=None)
                rt.start()
                self.assertEqual(self.transport_of(rt)._verify_media, flag)
                rt.stop()

    def test_injected_transport_wins(self):
        injected = tr.FakeTransport()
        cfg = self.make_config(cameras={"allowed_networks": ["192.168.10.0/24"], "transport": "rtsp"})
        rt = self.runtime(cfg, transport=injected)
        rt.start()
        self.assertIs(self.transport_of(rt), injected)


class RtspStatusTests(uir.UiRuntimeBase):
    def status_transport(self, transport, verify_media=False):
        cameras = {"allowed_networks": ["192.168.10.0/24"], "transport": transport}
        if verify_media:
            cameras["rtsp_verify_media"] = True
        cfg = self.make_config(cameras=cameras,
                               ui={"enabled": True, "listen_port": self.ui_port})
        rt = self.runtime(cfg, transport=None)
        rt.start()
        _, auth = self.sign_in(rt)
        status, _, body = self.ui("GET", "/ui/data/status", headers=auth)
        self.assertEqual(status, 200)
        rt.stop()
        return json.loads(body)["transport"]

    def test_status_reports_the_probe_honestly(self):
        self.assertEqual(self.status_transport("tcp"), "tcp_reachability_only")
        self.assertEqual(self.status_transport("rtsp"), "rtsp_options_describe")
        self.assertEqual(self.status_transport("rtsp", verify_media=True), "rtsp_media_verification")


if __name__ == "__main__":
    unittest.main()
