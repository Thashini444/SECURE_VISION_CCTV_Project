import contextlib
import io
import logging
import os
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

from securevision import commands
from securevision.__main__ import build_parser
from securevision.db import Database
from securevision.events import Category, Classification, EventStore, Severity, Source, new_event


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def sample_event(n=0):
    return new_event(camera_id="cam-01", category=Category.CONNECTIVITY, severity=Severity.LOW, source=Source.HEALTH_MONITOR,
                     classification=Classification.OBSERVATION, evidence={"detail": f"legacy {n}"})


class CommandBase(unittest.TestCase):
    integrity = "chain"

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.addCleanup(self._close_logging)
        self.root = Path(self._tmp.name)
        (self.root / "config").mkdir()
        self.port = free_port()
        (self.root / "config" / "t.toml").write_text(
            f'[server]\nlisten_port = {self.port}\n[cameras]\nallowed_networks = ["192.168.10.0/24"]\n'
            f'[health]\npoll_interval_seconds = 3600.0\n[database]\nevent_integrity = "{self.integrity}"\n'
            '[auth]\nmax_failures = 3\n', encoding="utf-8")

    def _close_logging(self):
        logger = logging.getLogger("securevision")
        for handler in list(logger.handlers):
            logger.removeHandler(handler)
            handler.close()

    def run_cmd(self, *argv):
        args = build_parser().parse_args([*argv, "--config", "config/t.toml"] if argv[:2] != ("token", "create") else
                                         [*argv[:3], "--config", "config/t.toml", *argv[3:]])
        out, err = io.StringIO(), io.StringIO()
        ctx = commands.Context(args, self.root, out, err)
        handler = {
            ("init",): commands.cmd_init, ("status",): commands.cmd_status, ("stop",): commands.cmd_stop, ("run",): commands.cmd_run,
            ("token", "create"): commands.cmd_token_create, ("token", "list"): commands.cmd_token_list,
            ("token", "revoke"): commands.cmd_token_revoke, ("events", "verify"): commands.cmd_events_verify,
            ("events", "import-jsonl"): commands.cmd_events_import,
        }[argv[:2] if argv[0] in ("token", "events") else argv[:1]]
        return handler(ctx), out.getvalue(), err.getvalue()

    def db_path(self):
        return self.root / "data" / "securevision.db"


class InitTests(CommandBase):
    def test_init_creates_database_and_is_idempotent(self):
        code, out, _ = self.run_cmd("init")
        self.assertEqual(code, 0)
        self.assertTrue(self.db_path().exists())
        before = self.db_path().read_bytes()
        code, out, _ = self.run_cmd("init")
        self.assertEqual(code, 0)
        self.assertIn("Already initialised", out)
        db = Database(self.db_path(), readonly=True)
        self.addCleanup(db.close)
        self.assertEqual(db.query("SELECT COUNT(*) FROM lifecycle_records WHERE kind='initialised'"), [(1,)])
        del before

    def test_commands_fail_closed_without_database(self):
        for argv in (("token", "list"), ("events", "verify"), ("token", "create", "x")):
            code, _, err = self.run_cmd(*argv)
            self.assertEqual(code, 1, argv)
            self.assertIn("init", err)

    def test_invalid_config_is_a_usage_error(self):
        (self.root / "config" / "t.toml").write_text('[server]\nlisten_host = "0.0.0.0"\n', encoding="utf-8")
        code, _, err = self.run_cmd("init")
        self.assertEqual(code, 2)
        self.assertIn("Configuration refused", err)
        self.assertFalse(self.db_path().exists())

    @unittest.skipIf(os.name == "nt", "off-Windows behaviour")
    def test_hmac_init_fails_closed_off_windows_and_leaves_nothing(self):
        (self.root / "config" / "t.toml").write_text(f'[server]\nlisten_port = {self.port}\n', encoding="utf-8")  # default: hmac
        code, _, err = self.run_cmd("init")
        self.assertEqual(code, 1)
        self.assertFalse(self.db_path().exists())
        self.assertFalse((self.root / "data" / "event_hmac_key.dpapi").exists())


class TokenCommandTests(CommandBase):
    def setUp(self):
        super().setUp()
        self.run_cmd("init")

    def test_create_shows_token_once_and_never_stores_it(self):
        code, out, _ = self.run_cmd("token", "create", "operator-console")
        self.assertEqual(code, 0)
        token = next(line for line in out.splitlines() if line.startswith("svt_"))
        secret_part = token.split("_", 2)[2]
        for argv in (("token", "list"), ("status",)):
            _, listing, _ = self.run_cmd(*argv)
            self.assertNotIn(secret_part, listing)
        data = b"".join(p.read_bytes() for p in (self.root / "data").glob("securevision.db*"))
        self.assertNotIn(secret_part.encode(), data)
        self.assertEqual(out.count(token), 1)

    def test_token_not_written_to_logs(self):
        code, out, err = self.run_cmd("token", "create", "operator-console")
        token = next(line for line in out.splitlines() if line.startswith("svt_"))
        for log_file in self.root.rglob("*.log*"):
            self.assertNotIn(token, log_file.read_text(encoding="utf-8", errors="ignore"))
        self.assertNotIn(token, err)

    def test_list_and_revoke(self):
        _, out, _ = self.run_cmd("token", "create", "a", "--scope", "events:read")
        token_id = next(line for line in out.splitlines() if line.startswith("Token id:")).split()[-1]
        _, listing, _ = self.run_cmd("token", "list")
        self.assertIn("active", listing)
        self.assertIn("scopes=events:read", listing)
        self.assertEqual(self.run_cmd("token", "revoke", token_id)[0], 0)
        self.assertIn("revoked", self.run_cmd("token", "list")[1])
        self.assertEqual(self.run_cmd("token", "revoke", token_id)[0], 1)  # nothing left to revoke

    def test_bad_scope_and_bad_id(self):
        self.assertEqual(self.run_cmd("token", "create", "a", "--scope", "cameras:write")[0], 2)
        code, _, err = self.run_cmd("token", "revoke", "../etc")
        self.assertEqual(code, 1)
        self.assertIn("Invalid token id", err)

    def test_no_secret_accepted_on_the_command_line(self):
        parser = build_parser()
        for argv in (["token", "revoke", "--token", "x"], ["token", "create", "n", "--password", "x"], ["init", "--key", "x"]):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parser.parse_args(argv)


class EventCommandTests(CommandBase):
    def setUp(self):
        super().setUp()
        self.run_cmd("init")

    def make_legacy(self, count=3):
        legacy = EventStore(self.root / "legacy", max_records_per_file=50, backup_files=1)
        for i in range(count):
            legacy.append(sample_event(i))
        return self.root / "legacy"

    def test_verify_ok_and_detects_tampering(self):
        self.assertEqual(self.run_cmd("events", "verify")[0], 0)
        self.run_cmd("events", "import-jsonl", "--source", str(self.make_legacy()))
        code, out, _ = self.run_cmd("events", "verify")
        self.assertEqual(code, 0)
        self.assertIn("3 record(s) verified", out)
        import sqlite3
        con = sqlite3.connect(self.db_path())
        con.execute("DROP TRIGGER events_no_update")
        con.execute("UPDATE events SET record_json = replace(record_json, 'legacy 1', 'edited') WHERE seq = 2")
        con.execute("CREATE TRIGGER events_no_update BEFORE UPDATE ON events BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;")
        con.commit()
        con.close()
        code, out, _ = self.run_cmd("events", "verify")
        self.assertEqual(code, 1)
        self.assertIn("FAILED", out)
        self.assertIn("sequence 2", out)

    def test_import_dry_run_then_real_then_repeat(self):
        legacy = str(self.make_legacy())
        code, out, _ = self.run_cmd("events", "import-jsonl", "--source", legacy, "--dry-run")
        self.assertEqual(code, 0)
        self.assertIn("Would import 3", out)
        self.assertIn("0 event(s)", self.run_cmd("status")[1])
        self.assertIn("Imported 3", self.run_cmd("events", "import-jsonl", "--source", legacy)[1])
        out = self.run_cmd("events", "import-jsonl", "--source", legacy)[1]
        self.assertIn("Imported 0", out)
        self.assertIn("3 already imported", out)
        self.assertIn("3 event(s)", self.run_cmd("status")[1])

    def test_import_missing_source_fails(self):
        code, _, err = self.run_cmd("events", "import-jsonl", "--source", str(self.root / "none"))
        self.assertEqual(code, 1)


class RunStopStatusTests(CommandBase):
    def test_status_not_running_exit_3_and_honest_about_limits(self):
        code, out, _ = self.run_cmd("status")
        self.assertEqual(code, 3)
        self.assertIn("not initialised", out)
        self.assertIn("TCP reachability only", out)
        self.assertIn("not production authentication", out)

    def test_stop_when_not_running(self):
        code, out, _ = self.run_cmd("stop")
        self.assertEqual(code, 1)
        self.assertIn("Not running", out)

    @unittest.skipUnless(os.name == "nt", "the run command uses the DPAPI credential provider, which exists only on Windows")
    def test_run_status_stop_end_to_end(self):
        self.run_cmd("init")
        result = {}

        def runner():
            result["run"] = self.run_cmd("run")

        thread = threading.Thread(target=runner, daemon=True)
        thread.start()
        deadline = time.monotonic() + 15
        running = False
        while time.monotonic() < deadline:
            code, out, _ = self.run_cmd("status")
            if code == 0:
                running = True
                break
            time.sleep(0.2)
        self.assertTrue(running, "runtime did not report running")
        self.assertIn("API 127.0.0.1:%d" % self.port, out)
        code, out, _ = self.run_cmd("stop")
        self.assertEqual(code, 0, out)
        thread.join(timeout=15)
        self.assertFalse(thread.is_alive())
        self.assertEqual(result["run"][0], 0)
        self.assertIn("running. API on http://127.0.0.1", result["run"][1])
        self.assertEqual(self.run_cmd("status")[0], 3)

    def test_run_refuses_without_database(self):
        code, _, err = self.run_cmd("run")
        self.assertEqual(code, 1)
        self.assertIn("init", err)


@unittest.skipUnless(os.name == "nt", "real DPAPI requires Windows")
class WindowsHmacInitTests(CommandBase):
    integrity = "hmac"

    def test_init_creates_dpapi_key_then_verify_and_run_refuse_without_it(self):
        self.assertEqual(self.run_cmd("init")[0], 0)
        key_path = self.root / "data" / "event_hmac_key.dpapi"
        self.assertTrue(key_path.exists())
        self.assertEqual(self.run_cmd("events", "verify")[0], 0)
        self.assertEqual(self.run_cmd("init")[0], 0)  # idempotent; the key is not replaced
        key_path.unlink()
        for argv in (("events", "verify"), ("run",), ("init",)):
            code, _, err = self.run_cmd(*argv)
            self.assertEqual(code, 1, argv)
            self.assertIn("key", err)


if __name__ == "__main__":
    unittest.main()
