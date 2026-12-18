import http.client
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

from securevision.cameras import CameraRegistry
from securevision.config import parse_config
from securevision.connection import Stage, StageOutcome
from securevision.credentials import MockCredentialProvider
from securevision.db import Database
from securevision.eventdb import SqliteEventStore
from securevision.runtime import (STATE_FILE, STOP_FILE, Runtime, RuntimeFailure, read_status, request_stop)

KEY = bytes(range(32))
CAMERA = {"camera_id": "lobby-01", "display_name": "Lobby", "ip": "192.168.10.21", "port": 554,
          "stream_path": "/live", "manufacturer": "ExampleCorp", "model": "DC-2100",
          "credential_ref": "lobby-01-admin", "enabled": True}


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class FakeTransport:
    """Never touches a network. TCP stage reports the camera unreachable."""

    def __init__(self):
        self.tcp_calls = 0

    def tcp_check(self, address, port, timeout_seconds):
        self.tcp_calls += 1
        return StageOutcome(Stage.UNREACHABLE)

    def rtsp_authenticate(self, *args):
        return StageOutcome(Stage.UNSUPPORTED)

    def verify_stream(self, *args):
        return StageOutcome(Stage.UNSUPPORTED)

    def close(self, handle):
        return None


class RuntimeBase(unittest.TestCase):
    integrity = "chain"
    extra = {}

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.port = free_port()
        self.config = self.make_config()
        self.db_path = self.root / "data" / "securevision.db"
        self.db_path.parent.mkdir(parents=True)
        self.runtimes = []

    def make_config(self, **overrides):
        data = {
            "server": {"listen_port": self.port},
            "cameras": {"allowed_networks": ["192.168.10.0/24"]},
            "health": {"poll_interval_seconds": 3600.0},
            "database": {"event_integrity": self.integrity},
        }
        data.update(self.extra)
        data.update(overrides)
        return parse_config(data)

    def init_db(self, mode=None):
        db = Database(self.db_path, create=True)
        mode = mode or self.integrity
        SqliteEventStore(db, mode, KEY if mode == "hmac" else None)
        db.close()

    def runtime(self, config=None, **kwargs):
        kwargs.setdefault("credentials", MockCredentialProvider({"lobby-01-admin": ("u", "p")}))
        kwargs.setdefault("transport", FakeTransport())
        kwargs.setdefault("integrity_key", KEY if self.integrity == "hmac" else None)
        rt = Runtime(config or self.config, self.root, **kwargs)
        self.runtimes.append(rt)
        self.addCleanup(rt.stop)
        return rt

    def state_dir(self):
        return self.root / "data" / "run"


class StartStopTests(RuntimeBase):
    def get(self, rt, path, token):
        host, port = rt.api_address
        conn = http.client.HTTPConnection(host, port, timeout=5)
        conn.request("GET", path, headers={"Host": f"127.0.0.1:{port}", "Authorization": f"Bearer {token}"})
        status = conn.getresponse().status
        conn.close()
        return status

    def test_start_serve_stop(self):
        self.init_db()
        rt = self.runtime()
        rt.start()
        host, port = rt.api_address
        self.assertEqual((host, port), ("127.0.0.1", self.port))
        status = read_status(self.state_dir())
        self.assertEqual((status.state, status.phase, status.api_port), ("running", "running", self.port))
        token = rt.tokens.create("viewer").token
        self.assertEqual(self.get(rt, "/api/v1/cameras", token), 200)
        self.assertEqual(self.get(rt, "/api/v1/cameras", "bad"), 401)
        rt.stop()
        self.assertEqual(read_status(self.state_dir()).state, "stopped")
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", self.port), timeout=1)
        db = Database(self.db_path)
        self.addCleanup(db.close)
        kinds = [r[0] for r in db.query("SELECT kind FROM lifecycle_records ORDER BY seq")]
        self.assertIn("runtime_started", kinds)
        self.assertEqual(kinds[-1], "runtime_stopped")

    def test_stop_is_idempotent_and_restartable(self):
        self.init_db()
        rt = self.runtime()
        rt.start()
        rt.stop()
        rt.stop()
        rt2 = self.runtime()
        rt2.start()
        rt2.stop()

    def test_binds_loopback_only(self):
        self.init_db()
        rt = self.runtime()
        rt.start()
        self.assertTrue(rt.api_address[0] in ("127.0.0.1", "::1"))

    def test_hmac_mode_with_injected_key(self):
        type(self).integrity = "hmac"
        self.addCleanup(setattr, type(self), "integrity", "chain")
        self.config = self.make_config(database={"event_integrity": "hmac"})
        self.init_db("hmac")
        rt = self.runtime(integrity_key=KEY)
        rt.start()
        self.assertEqual(rt.events.mode, "hmac")
        self.assertTrue(rt.events.verify().ok)


class RefusalTests(RuntimeBase):
    def assert_refused(self, rt, text=None):
        with self.assertRaises(RuntimeFailure) as ctx:
            rt.start()
        if text:
            self.assertIn(text, str(ctx.exception))
        self.assertEqual(read_status(self.state_dir()).state, "stopped")  # nothing left behind
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", self.port), timeout=0.5)  # nothing listening

    def test_missing_database(self):
        self.assert_refused(self.runtime(), "init")

    def test_corrupt_database(self):
        self.db_path.write_bytes(b"corrupt" * 200)
        self.assert_refused(self.runtime())

    def test_missing_dpapi_key_in_hmac_mode(self):
        self.config = self.make_config(database={"event_integrity": "hmac"})
        self.init_db("hmac")
        self.assert_refused(self.runtime(integrity_key=None), "key")

    def test_chain_mode_mismatch(self):
        self.init_db("chain")
        self.config = self.make_config(database={"event_integrity": "hmac"})
        self.assert_refused(self.runtime(integrity_key=KEY))

    def test_broken_chain(self):
        self.init_db()
        db = Database(self.db_path)
        store = SqliteEventStore(db, "chain")
        from securevision.events import Category, Classification, Severity, Source, new_event
        store.append(new_event(camera_id=None, category=Category.CONFIGURATION, severity=Severity.INFO, source=Source.OPERATOR,
                               classification=Classification.OBSERVATION))
        db.close()
        import sqlite3
        con = sqlite3.connect(self.db_path)
        con.execute("DROP TRIGGER events_no_update")
        con.execute("UPDATE events SET record_json = replace(record_json, 'configuration', 'connectivity')")
        con.execute("CREATE TRIGGER events_no_update BEFORE UPDATE ON events BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;")
        con.commit()
        con.close()
        self.assert_refused(self.runtime(), "chain")

    def test_non_loopback_bind_refused(self):
        self.init_db()
        config = parse_config({"server": {"listen_host": "192.168.10.5", "allow_lan_bind": True, "listen_port": self.port},
                               "database": {"event_integrity": "chain"}})
        self.assert_refused(self.runtime(config), "loopback")

    def test_notifications_refused(self):
        self.init_db()
        config = parse_config({"server": {"listen_port": self.port}, "notifications": {"enabled": True, "allowed_hosts": ["example.org"]},
                               "database": {"event_integrity": "chain"}})
        self.assert_refused(self.runtime(config), "Notifications")

    def test_corrupt_registry_unwinds_cleanly(self):
        self.init_db()
        (self.root / "data" / "cameras.json").write_text("{not json", encoding="utf-8")
        self.assert_refused(self.runtime())
        self.db_path.rename(self.db_path.with_suffix(".moved"))  # fails on Windows if the DB handle leaked

    def test_unavailable_credential_provider_refused(self):
        self.init_db()
        # No injected provider: DPAPI is Windows-only and is not exercised here; on other platforms it must fail closed.
        import os
        if os.name == "nt":
            self.skipTest("DPAPI provider is available on Windows")
        rt = Runtime(self.config, self.root, transport=FakeTransport())
        self.assert_refused(rt)

    def test_port_in_use_refused_and_unwound(self):
        self.init_db()
        with socket.socket() as blocker:
            blocker.bind(("127.0.0.1", self.port))
            blocker.listen(1)
            self.assert_refused_no_port_check(self.runtime())

    def assert_refused_no_port_check(self, rt):
        with self.assertRaises(RuntimeFailure):
            rt.start()
        self.assertEqual(read_status(self.state_dir()).state, "stopped")


class SingleInstanceTests(RuntimeBase):
    def test_second_instance_refused_while_first_runs(self):
        self.init_db()
        first = self.runtime(pid=111, alive=lambda p: True)
        first.start()
        second = self.runtime(self.make_config(server={"listen_port": free_port()}), pid=222, alive=lambda p: True)
        with self.assertRaises(RuntimeFailure) as ctx:
            second.start()
        self.assertIn("already running", str(ctx.exception))
        self.assertEqual(read_status(self.state_dir(), lambda p: True).pid, 111)  # first instance's state untouched

    def test_stale_state_is_replaced_and_recorded(self):
        self.init_db()
        self.state_dir().mkdir(parents=True)
        (self.state_dir() / STATE_FILE).write_text('{"pid": 111, "phase": "running"}', encoding="utf-8")  # a crashed run's leftover
        second = self.runtime(pid=222, alive=lambda p: p == 222)
        self.assertEqual(read_status(self.state_dir(), second._alive).state, "stale")
        second.start()
        second.stop()
        db = Database(self.db_path, readonly=True)
        self.addCleanup(db.close)
        kinds = [r[0] for r in db.query("SELECT kind FROM lifecycle_records")]
        self.assertIn("stale_runtime_replaced", kinds)

    def test_corrupt_state_file_counts_as_stale(self):
        self.init_db()
        self.state_dir().mkdir(parents=True)
        (self.state_dir() / STATE_FILE).write_text("garbage", encoding="utf-8")
        rt = self.runtime()
        rt.start()
        self.assertEqual(read_status(self.state_dir()).state, "running")


class StopRequestTests(RuntimeBase):
    def test_stop_request_ends_wait_and_is_cleared_on_next_start(self):
        self.init_db()
        rt = self.runtime()
        rt.start()
        request_stop(self.state_dir())
        self.assertEqual(rt.run_until_stopped(threading.Event(), poll_seconds=0.05), "stop request")
        rt.stop()
        request_stop(self.state_dir())  # leftover request from an earlier run
        rt2 = self.runtime()
        rt2.start()
        self.assertFalse((self.state_dir() / STOP_FILE).exists())
        done = threading.Event()
        done.set()
        self.assertEqual(rt2.run_until_stopped(done, poll_seconds=0.05), "signal")

    def test_state_file_removed_on_stop(self):
        self.init_db()
        rt = self.runtime()
        rt.start()
        self.assertTrue((self.state_dir() / STATE_FILE).exists())
        rt.stop()
        self.assertFalse((self.state_dir() / STATE_FILE).exists())


class PersistenceAcrossRestartTests(RuntimeBase):
    def test_health_and_events_survive_restart(self):
        self.init_db()
        registry = CameraRegistry.load(self.root / "data" / "cameras.json", self.config.cameras.allowed_networks)
        registry.add(CAMERA)
        registry.save(self.root / "data" / "cameras.json")
        rt = self.runtime()
        rt.start()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:  # the background service may be mid-poll; wait for a recorded result
            rt.monitor.poll_once()
            failures = rt.monitor.snapshot("lobby-01")["consecutive_connectivity_failures"]
            if failures >= 1:
                break
            time.sleep(0.05)
        self.assertGreaterEqual(failures, 1)
        count = rt.events.count()
        self.assertGreaterEqual(count, 1)
        rt.stop()

        rt2 = self.runtime()
        rt2.start()
        snap = rt2.monitor.snapshot("lobby-01")
        self.assertEqual(snap["consecutive_connectivity_failures"], failures)
        self.assertEqual(snap["health"], "unknown")  # restored history is not presented as live
        self.assertGreaterEqual(rt2.events.count(), count)
        self.assertTrue(rt2.events.verify().ok)


if __name__ == "__main__":
    unittest.main()
