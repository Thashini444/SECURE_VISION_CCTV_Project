import os
import tempfile
import unittest
from pathlib import Path

from securevision.config import ConfigError, parse_config
from securevision.db import Database
from securevision.doctor import run_checks
from securevision.eventdb import SqliteEventStore
from securevision.events import Category, Classification, Severity, Source, new_event

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "config" / "securevision.example.toml"


class ConfigTests(unittest.TestCase):
    def test_defaults_are_secure(self):
        cfg = parse_config({})
        self.assertEqual(cfg.database.event_integrity, "hmac")
        self.assertEqual(cfg.auth.token_lifetime_days, 30)
        self.assertEqual(cfg.auth.max_failures, 5)
        self.assertEqual(str(cfg.runtime.state_dir).replace("\\", "/"), "data/run")

    def test_example_config_matches_defaults(self):
        import tomllib
        with EXAMPLE.open("rb") as handle:
            cfg = parse_config(tomllib.load(handle))
        self.assertEqual(cfg.database.event_integrity, "hmac")
        self.assertEqual(cfg.auth.cooldown_seconds, 300.0)

    def test_invalid_values_rejected(self):
        bad = [
            {"database": {"event_integrity": "none"}},
            {"database": {"path": ""}},
            {"database": {"path": "data/x", "hmac_key_path": "data/x"}},
            {"database": {"unknown": 1}},
            {"auth": {"token_lifetime_days": 0}},
            {"auth": {"token_lifetime_days": 366}},
            {"auth": {"max_failures": 0}},
            {"auth": {"cooldown_seconds": 1}},
            {"auth": {"failure_window_seconds": True}},
            {"runtime": {"state_dir": ""}},
            {"runtime": {"other": 1}},
        ]
        for data in bad:
            with self.assertRaises(ConfigError, msg=data):
                parse_config(data)

    def test_secret_guard_still_blocks_literal_tokens(self):
        for data in ({"auth": {"token": "abc"}}, {"auth": {"api_key": "abc"}}, {"database": {"hmac_secret": "abc"}}):
            with self.assertRaises(ConfigError, msg=data):
                parse_config(data)

    def test_lifetime_key_is_not_mistaken_for_a_secret(self):
        self.assertEqual(parse_config({"auth": {"token_lifetime_days": 7}}).auth.token_lifetime_days, 7)

    def test_existing_security_rules_unchanged(self):
        for data in ({"server": {"listen_host": "0.0.0.0"}}, {"storage": {"cloud_storage_enabled": True}}):
            with self.assertRaises(ConfigError):
                parse_config(data)


class DoctorExtensionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.project = Path(self._tmp.name)
        (self.project / "config").mkdir()

    def write(self, text):
        path = self.project / "config" / "c.toml"
        path.write_text(text, encoding="utf-8")
        return path

    def results(self, text):
        return {r.name: r for r in run_checks(self.write(text), self.project)}

    def test_fresh_project_passes_and_creates_no_database(self):
        res = self.results(EXAMPLE.read_text(encoding="utf-8"))
        self.assertTrue(all(r.passed for r in res.values()), [f"{r.name}: {r.detail}" for r in res.values() if not r.passed])
        self.assertIn("api_loopback_only", res)
        self.assertFalse((self.project / "data" / "securevision.db").exists())
        self.assertFalse((self.project / "data" / "run").exists())

    def test_lan_bind_flagged_because_runtime_would_refuse(self):
        res = self.results('[server]\nlisten_host = "192.168.10.5"\nallow_lan_bind = true\n')
        self.assertFalse(res["api_loopback_only"].passed)

    def test_corrupt_database_fails(self):
        (self.project / "data").mkdir()
        (self.project / "data" / "securevision.db").write_bytes(b"junk" * 300)
        res = self.results('[database]\nevent_integrity = "chain"\n')
        self.assertFalse(res["database"].passed)

    def test_valid_database_and_chain_verified_read_only(self):
        (self.project / "data").mkdir()
        db_path = self.project / "data" / "securevision.db"
        db = Database(db_path, create=True)
        store = SqliteEventStore(db, "chain")
        store.append(new_event(camera_id=None, category=Category.CONFIGURATION, severity=Severity.INFO, source=Source.OPERATOR,
                               classification=Classification.OBSERVATION))
        db.close()
        before = db_path.read_bytes()
        res = self.results('[database]\nevent_integrity = "chain"\n')
        self.assertTrue(res["database"].passed)
        self.assertTrue(res["event_chain"].passed, res["event_chain"].detail)
        self.assertIn("1 record", res["event_chain"].detail)
        self.assertEqual(db_path.read_bytes(), before)  # doctor did not modify the database

    def test_missing_key_in_hmac_mode_fails(self):
        (self.project / "data").mkdir()
        db = Database(self.project / "data" / "securevision.db", create=True)
        SqliteEventStore(db, "hmac", bytes(32))
        db.close()
        res = self.results("")  # default mode is hmac; no key file exists
        self.assertTrue(res["database"].passed)
        self.assertFalse(res["event_chain"].passed)
        self.assertIn("key", res["event_chain"].detail)

    def test_mode_mismatch_fails(self):
        (self.project / "data").mkdir()
        db = Database(self.project / "data" / "securevision.db", create=True)
        SqliteEventStore(db, "chain")
        db.close()
        # Configured hmac against a chain-mode database. Without a key this fails on the key; with the mode it fails closed too.
        res = self.results('[database]\nevent_integrity = "hmac"\n')
        self.assertFalse(res["event_chain"].passed)

    def test_stale_runtime_state_reported_but_not_failed(self):
        run_dir = self.project / "data" / "run"
        run_dir.mkdir(parents=True)
        (run_dir / "runtime.json").write_text('{"pid": 999999999}', encoding="utf-8")
        res = self.results('[database]\nevent_integrity = "chain"\n')
        self.assertTrue(res["runtime_state"].passed)
        self.assertIn("stale", res["runtime_state"].detail)


if __name__ == "__main__":
    unittest.main()
