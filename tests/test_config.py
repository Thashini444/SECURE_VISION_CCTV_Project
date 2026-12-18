import tempfile
import unittest
from pathlib import Path

from securevision.config import ConfigError, load_config, parse_config

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "config" / "securevision.example.toml"


class ConfigTests(unittest.TestCase):
    def test_example_config_loads_with_secure_defaults(self):
        cfg = load_config(EXAMPLE)
        self.assertEqual(cfg.server.listen_host, "127.0.0.1")
        self.assertFalse(cfg.server.allow_lan_bind)
        self.assertFalse(cfg.storage.cloud_storage_enabled)
        self.assertFalse(cfg.notifications.enabled)
        self.assertEqual(cfg.notifications.allowed_hosts, ())

    def test_empty_mapping_uses_defaults(self):
        cfg = parse_config({})
        self.assertEqual(cfg.server.listen_host, "127.0.0.1")
        self.assertEqual(cfg.storage.retention_days, 30)

    def test_wildcard_bind_rejected(self):
        for host in ("0.0.0.0", "::", ""):
            with self.subTest(host=host), self.assertRaises(ConfigError):
                parse_config({"server": {"listen_host": host}})

    def test_public_ip_rejected_even_with_lan_flag(self):
        with self.assertRaises(ConfigError):
            parse_config({"server": {"listen_host": "8.8.8.8", "allow_lan_bind": True}})

    def test_lan_ip_requires_explicit_flag(self):
        with self.assertRaises(ConfigError):
            parse_config({"server": {"listen_host": "192.168.10.5"}})
        cfg = parse_config({"server": {"listen_host": "192.168.10.5", "allow_lan_bind": True}})
        self.assertEqual(cfg.server.listen_host, "192.168.10.5")

    def test_cloud_storage_cannot_be_enabled(self):
        with self.assertRaises(ConfigError):
            parse_config({"storage": {"cloud_storage_enabled": True}})

    def test_unknown_keys_and_sections_rejected(self):
        with self.assertRaises(ConfigError):
            parse_config({"server": {"listen_hots": "127.0.0.1"}})
        with self.assertRaises(ConfigError):
            parse_config({"remote_access": {"enabled": True}})

    def test_literal_secrets_rejected(self):
        with self.assertRaises(ConfigError):
            parse_config({"server": {"api_token": "abc123"}})
        with self.assertRaises(ConfigError):
            parse_config({"storage": {"camera_password": "hunter2"}})

    def test_secret_env_reference_allowed_by_secret_check(self):
        # The literal-secret guard must accept *_env references. Phase 01 has no
        # secret-bearing schema keys yet, so the schema itself still rejects them as unknown.
        from securevision.config import _check_no_literal_secrets

        _check_no_literal_secrets("server", {"api_token_env": "SV_API_TOKEN"})  # must not raise
        with self.assertRaises(ConfigError):
            parse_config({"server": {"api_token_env": "SV_API_TOKEN"}})

    def test_secret_env_reference_must_be_env_style(self):
        with self.assertRaises(ConfigError):
            parse_config({"server": {"api_token_env": "my token"}})

    def test_retention_bounds(self):
        for bad in (0, 366, "30", True):
            with self.subTest(value=bad), self.assertRaises(ConfigError):
                parse_config({"storage": {"retention_days": bad}})

    def test_notifications_require_allowlist_when_enabled(self):
        with self.assertRaises(ConfigError):
            parse_config({"notifications": {"enabled": True, "allowed_hosts": []}})

    def test_notification_hosts_validated(self):
        for bad in ("*.example.com", "https://example.com", "example.com:443", "exa mple.com", "example.com/path"):
            with self.subTest(host=bad), self.assertRaises(ConfigError):
                parse_config({"notifications": {"allowed_hosts": [bad]}})
        cfg = parse_config({"notifications": {"enabled": True, "allowed_hosts": ["Hooks.Example.com"]}})
        self.assertEqual(cfg.notifications.allowed_hosts, ("hooks.example.com",))

    def test_missing_and_malformed_files(self):
        with self.assertRaises(ConfigError):
            load_config(ROOT / "config" / "does_not_exist.toml")
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.toml"
            bad.write_text("[server\nlisten_port = ", encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(bad)


if __name__ == "__main__":
    unittest.main()
