import ipaddress
import sqlite3
import tempfile
import unittest
from pathlib import Path

from securevision.cameras import CameraRegistry
from securevision.config import HealthPolicyConfig
from securevision.connection import ConnectionResult, ConnectionStatus, SessionState
from securevision.db import Database
from securevision.eventdb import SqliteEventStore
from securevision.events import Classification
from securevision.health import CameraHealthMonitor, HealthState
from securevision.healthdb import HealthStoreError, PersistedHealth, SqliteHealthStore

NET = (ipaddress.ip_network("192.168.10.0/24"),)
TS = "2026-12-18T08:00:00+00:00"


class Manager:
    def connect(self, camera_id):
        raise AssertionError("not used")

    def shutdown(self):
        pass


def res(status):
    return ConnectionResult("lobby-01", status, SessionState.FAILED, 1, "192.168.10.21:554", status.value)


class HealthPersistenceTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = Path(self._tmp.name) / "sv.db"
        self.db = Database(self.path, create=True)
        self.addCleanup(self.db.close)
        self.events = SqliteEventStore(self.db, "chain")
        self.store = SqliteHealthStore(self.db)

    def registry(self):
        r = CameraRegistry(NET, clock=lambda: TS)
        r.add({"camera_id": "lobby-01", "display_name": "Lobby", "ip": "192.168.10.21", "port": 554,
               "stream_path": "/live", "manufacturer": "ExampleCorp", "model": "DC-2100",
               "credential_ref": "lobby-01-admin", "enabled": True})
        return r

    def monitor(self, registry=None):
        return CameraHealthMonitor(registry or self.registry(), Manager(), self.events,
                                   HealthPolicyConfig(offline_after_failures=3, event_cooldown_seconds=0.0),
                                   utc=lambda: TS, state_store=self.store)

    def test_observe_persists(self):
        m = self.monitor()
        m.observe(res(ConnectionStatus.UNREACHABLE))
        m.observe(res(ConnectionStatus.UNREACHABLE))
        row = self.store.load_all()["lobby-01"]
        self.assertEqual(row.consecutive_failures, 2)
        self.assertEqual(row.state, HealthState.DEGRADED.value)

    def test_restore_keeps_counters_but_reports_unknown(self):
        m = self.monitor()
        for _ in range(3):
            m.observe(res(ConnectionStatus.UNREACHABLE))
        self.assertEqual(m.snapshot("lobby-01")["health"], "offline")
        m2 = self.monitor()
        self.assertEqual(m2.restore(), 1)
        snap = m2.snapshot("lobby-01")
        self.assertEqual(snap["health"], HealthState.UNKNOWN.value)  # persisted state is not presented as live
        self.assertEqual(snap["failure_class"], "none")
        self.assertEqual(snap["consecutive_connectivity_failures"], 3)

    def test_restart_does_not_reset_failure_count(self):
        m = self.monitor()
        m.observe(res(ConnectionStatus.UNREACHABLE))
        m.observe(res(ConnectionStatus.UNREACHABLE))
        m2 = self.monitor()
        m2.restore()
        self.assertEqual(m2.observe(res(ConnectionStatus.UNREACHABLE)), HealthState.OFFLINE)  # third failure overall

    def test_was_verified_survives_restart_so_auth_failure_stays_suspected(self):
        m = self.monitor()
        m.observe(res(ConnectionStatus.OPERATIONAL))
        m2 = self.monitor()
        m2.restore()
        m2.observe(res(ConnectionStatus.AUTH_FAILED))
        newest = self.events.recent(1)[0]
        self.assertEqual(newest.classification, Classification.SUSPECTED_THREAT)

    def test_without_store_nothing_changes(self):
        m = CameraHealthMonitor(self.registry(), Manager(), self.events, HealthPolicyConfig(), utc=lambda: TS)
        self.assertEqual(m.restore(), 0)
        m.observe(res(ConnectionStatus.UNREACHABLE))
        self.assertEqual(self.store.count(), 0)

    def test_persistence_failure_does_not_stop_monitoring(self):
        class Broken:
            def save(self, row):
                raise RuntimeError("disk full")

            def load_all(self):
                return {}

        m = CameraHealthMonitor(self.registry(), Manager(), self.events, HealthPolicyConfig(), utc=lambda: TS, state_store=Broken())
        with self.assertLogs("securevision.health", level="ERROR"):
            self.assertEqual(m.observe(res(ConnectionStatus.UNREACHABLE)), HealthState.DEGRADED)

    def test_malformed_persisted_row_fails_closed(self):
        self.store.save(PersistedHealth("lobby-01", "offline", "connectivity", 1, None, None, False, TS))
        con = sqlite3.connect(self.path)
        con.execute("UPDATE health_state SET was_verified = 7")
        con.commit()
        con.close()
        with self.assertRaises(HealthStoreError):
            self.monitor().restore()


if __name__ == "__main__":
    unittest.main()
