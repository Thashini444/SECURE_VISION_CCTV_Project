"""Regression tests for weaknesses found in the Phase 01 security review (see docs/SECURITY_REVIEW_PHASE01.md)."""

import ipaddress
import logging
import tempfile
import unittest
from pathlib import Path

from securevision.config import ConfigError, parse_config
from securevision.logging_setup import LOG_FILE_NAME, setup_logging
from securevision.redaction import MASK, redact


class ConfigBypassRegressionTests(unittest.TestCase):
    def test_unspecified_ipv6_written_in_full_is_rejected_even_with_lan_flag(self):
        for host in ("0:0:0:0:0:0:0:0", "::", "0000:0000::0000"):
            with self.subTest(host=host), self.assertRaises(ConfigError):
                parse_config({"server": {"listen_host": host, "allow_lan_bind": True}})

    def test_notification_ip_literal_rejected(self):
        for host in ("10.0.0.5", "192.168.1.1", "::1", "169.254.169.254"):
            with self.subTest(host=host), self.assertRaises(ConfigError):
                parse_config({"notifications": {"enabled": True, "allowed_hosts": [host]}})

    def test_cameras_section_defaults_to_no_permitted_networks(self):
        cfg = parse_config({})
        self.assertEqual(cfg.cameras.allowed_networks, ())
        self.assertEqual(cfg.cameras.credential_provider, "dpapi")

    def test_cameras_rejects_public_and_overbroad_networks(self):
        for net in ("8.8.8.0/24", "0.0.0.0/0", "192.168.10.1/24", "192.168.10.0/31", "127.0.0.0/8"):
            with self.subTest(net=net), self.assertRaises(ConfigError):
                parse_config({"cameras": {"allowed_networks": [net]}})

    def test_private_slash_eight_is_refused_as_overly_broad(self):
        # Phase 02 review: a /8 camera allowlist (16M addresses) is too broad. Bounds are in test_phase02_security_review.py.
        with self.assertRaises(ConfigError):
            parse_config({"cameras": {"allowed_networks": ["10.0.0.0/8"]}})

    def test_cameras_accepts_private_lan(self):
        cfg = parse_config({"cameras": {"allowed_networks": ["192.168.10.0/24"]}})
        self.assertEqual(cfg.cameras.allowed_networks, (ipaddress.ip_network("192.168.10.0/24"),))

    def test_unknown_provider_rejected(self):
        for name in ("plaintext", "env", "mock_on_prod"):
            with self.subTest(name=name), self.assertRaises(ConfigError):
                parse_config({"cameras": {"credential_provider": name}})

    def test_timing_bounds_enforced(self):
        bad = [
            {"connect_timeout_seconds": 0},
            {"connect_timeout_seconds": 999},
            {"max_attempts": 0},
            {"max_attempts": 6},
            {"max_attempts": True},
            {"backoff_base_seconds": 0.01},
            {"backoff_base_seconds": 2.0, "backoff_max_seconds": 1.0},
        ]
        for extra in bad:
            with self.subTest(extra=extra), self.assertRaises(ConfigError):
                parse_config({"cameras": extra})

    def test_credential_provider_name_not_mistaken_for_secret(self):
        cfg = parse_config({"cameras": {"credential_provider": "dpapi"}})
        self.assertEqual(cfg.cameras.credential_provider, "dpapi")


class RedactionRegressionTests(unittest.TestCase):
    def assertNoLeak(self, text, secret):
        out = redact(text)
        self.assertNotIn(secret, out, msg=out)

    def test_password_containing_at_sign_fully_masked(self):
        self.assertNoLeak("rtsp://admin:p@ss@10.0.0.5/live", "p@ss")
        self.assertNoLeak("rtsp://admin:p@ss@10.0.0.5/live", "ss@")

    def test_password_containing_slash_fully_masked(self):
        self.assertNoLeak("rtsp://admin:pa/ss@10.0.0.5/x", "pa/ss")

    def test_json_style_secret_masked(self):
        out = redact('{"username": "bob", "password": "abc123"}')
        self.assertNotIn("abc123", out)
        self.assertIn('"username": "bob"', out)

    def test_upper_case_key_masked(self):
        self.assertNotIn("hunter", redact("PASSWORD=hunter"))

    def test_credential_key_masked(self):
        self.assertNotIn("zzz", redact("credential=zzz"))

    def test_traceback_text_is_redacted(self):
        with tempfile.TemporaryDirectory() as tmp:
            logger = setup_logging(Path(tmp) / "logs", level=logging.DEBUG)
            try:
                raise RuntimeError("connect failed for rtsp://viewer:TRACEBACK-SECRET@10.0.0.9/live")
            except RuntimeError:
                logger.exception("camera failure")
            for h in logger.handlers:
                h.flush()
            text = (Path(tmp) / "logs" / LOG_FILE_NAME).read_text(encoding="utf-8")
            self.assertNotIn("TRACEBACK-SECRET", text)
            self.assertIn(MASK, text)
            for h in list(logger.handlers):
                logger.removeHandler(h)
                h.close()


if __name__ == "__main__":
    unittest.main()
