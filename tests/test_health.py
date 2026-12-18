import ipaddress
import tempfile
import threading
import unittest
from pathlib import Path

from securevision.cameras import CameraRegistry
from securevision.config import HealthPolicyConfig
from securevision.connection import ConnectionResult, ConnectionStatus, SessionState
from securevision.events import Classification, Category, EventStore, Verification
from securevision.health import CameraHealthMonitor, FailureClass, HealthMonitorService, HealthState

NET = (ipaddress.ip_network("192.168.10.0/24"),)
TS = "2026-12-18T08:00:00+00:00"


class Mono:
    def __init__(self):
        self.now = 500.0

    def __call__(self):
        return self.now


class StubManager:
    """Returns scripted results. Records calls. Never touches a network."""

    def __init__(self, script=None, on_connect=None):
        self.script = list(script or [])
        self.calls = []
        self.on_connect = on_connect
        self.shut = False

    def connect(self, camera_id):
        self.calls.append(camera_id)
        if self.on_connect:
            self.on_connect(camera_id)
        return self.script.pop(0)

    def shutdown(self):
        self.shut = True


def res(status, cid="lobby-01"):
    return ConnectionResult(cid, status, SessionState.FAILED, 1, "192.168.10.21:554", status.value)


OP = ConnectionStatus.OPERATIONAL


class HealthTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.registry = CameraRegistry(NET, clock=lambda: TS)
        self.registry.add({
            "camera_id": "lobby-01", "display_name": "Lobby", "ip": "192.168.10.21", "port": 554,
            "stream_path": "/live", "manufacturer": "ExampleCorp", "model": "DC-2100",
            "credential_ref": "lobby-01-admin", "enabled": True,
        })
        self.mono = Mono()
        self.store = EventStore(self.dir / "events", max_records_per_file=100, backup_files=2)
        self.utc_counter = [0]

    def tearDown(self):
        self._tmp.cleanup()

    def monitor(self, manager=None, *, offline_after=3, cooldown=60.0):
        policy = HealthPolicyConfig(offline_after_failures=offline_after, event_cooldown_seconds=cooldown, poll_interval_seconds=30.0)
        return CameraHealthMonitor(
            self.registry, manager or StubManager(), self.store, policy,
            monotonic=self.mono, utc=lambda: f"2026-12-18T08:{self.utc_counter[0]:02d}:00+00:00",
        )

    def events(self):
        return self.store.recent(200)


class StateTransitionTests(HealthTestBase):
    def test_operational_result_sets_online_with_both_timestamps(self):
        m = self.monitor()
        self.assertEqual(m.observe(res(OP)), HealthState.ONLINE)
        snap = m.snapshot("lobby-01")
        self.assertIsNotNone(snap["last_connected_utc"])
        self.assertIsNotNone(snap["last_stream_verified_utc"])
        self.assertEqual(self.registry.get("lobby-01").health, "online")

    def test_tcp_only_never_reports_online(self):
        m = self.monitor()
        state = m.observe(res(ConnectionStatus.TCP_REACHABLE_ONLY))
        self.assertEqual(state, HealthState.DEGRADED)
        self.assertEqual(m.snapshot("lobby-01")["failure_class"], FailureClass.UNVERIFIED.value)
        self.assertNotEqual(self.registry.get("lobby-01").health, "online")

    def test_connectivity_failures_degrade_then_go_offline_at_threshold(self):
        m = self.monitor(offline_after=3)
        self.assertEqual(m.observe(res(ConnectionStatus.UNREACHABLE)), HealthState.DEGRADED)
        self.assertEqual(m.observe(res(ConnectionStatus.TIMEOUT)), HealthState.DEGRADED)
        self.assertEqual(m.observe(res(ConnectionStatus.UNREACHABLE)), HealthState.OFFLINE)
        self.assertEqual(m.snapshot("lobby-01")["consecutive_connectivity_failures"], 3)

    def test_recovery_from_offline_to_online_emits_recovery_event(self):
        m = self.monitor(offline_after=1)
        m.observe(res(ConnectionStatus.UNREACHABLE))
        self.mono.now += 3600  # clear cooldown so the recovery is not suppressed
        m.observe(res(OP))
        categories = [e.category for e in self.events()]
        self.assertIn(Category.RECOVERY, categories)
        self.assertEqual(m.snapshot("lobby-01")["consecutive_connectivity_failures"], 0)

    def test_success_resets_failure_counter(self):
        m = self.monitor(offline_after=3)
        m.observe(res(ConnectionStatus.UNREACHABLE))
        m.observe(res(ConnectionStatus.UNREACHABLE))
        m.observe(res(OP))
        m.observe(res(ConnectionStatus.UNREACHABLE))
        self.assertEqual(m.observe(res(ConnectionStatus.UNREACHABLE)), HealthState.DEGRADED)

    def test_disabled_camera_reports_disabled(self):
        m = self.monitor()
        self.assertEqual(m.observe(res(ConnectionStatus.DISABLED)), HealthState.DISABLED)

    def test_already_active_and_cancelled_do_not_change_state(self):
        m = self.monitor()
        m.observe(res(OP))
        self.assertEqual(m.observe(res(ConnectionStatus.ALREADY_ACTIVE)), HealthState.ONLINE)
        self.assertEqual(m.observe(res(ConnectionStatus.CANCELLED)), HealthState.ONLINE)


class ClassificationTests(HealthTestBase):
    def test_authentication_failure_before_verification_is_observation_only(self):
        m = self.monitor()
        self.assertEqual(m.observe(res(ConnectionStatus.AUTH_FAILED)), HealthState.DEGRADED)
        ev = self.events()[0]
        self.assertEqual(ev.category, Category.AUTHENTICATION)
        self.assertEqual(ev.classification, Classification.OBSERVATION)

    def test_authentication_failure_after_verified_operation_is_suspected_not_confirmed(self):
        m = self.monitor()
        m.observe(res(OP))
        m.observe(res(ConnectionStatus.AUTH_FAILED))
        ev = [e for e in self.events() if e.category is Category.SUSPECTED_TAMPERING][0]
        self.assertEqual(ev.classification, Classification.SUSPECTED_THREAT)
        self.assertEqual(ev.verification, Verification.UNVERIFIED)
        self.assertNotEqual(ev.classification, Classification.CONFIRMED_INCIDENT)

    def test_stream_failure_is_stream_observation(self):
        m = self.monitor()
        self.assertEqual(m.observe(res(ConnectionStatus.STREAM_UNAVAILABLE)), HealthState.DEGRADED)
        ev = self.events()[0]
        self.assertEqual((ev.category, ev.classification), (Category.STREAM, Classification.OBSERVATION))
        self.assertEqual(m.snapshot("lobby-01")["failure_class"], FailureClass.STREAM.value)

    def test_unauthorized_destination_is_suspected_policy_violation_and_offline(self):
        m = self.monitor()
        self.assertEqual(m.observe(res(ConnectionStatus.UNAUTHORIZED)), HealthState.OFFLINE)
        ev = self.events()[0]
        self.assertEqual(ev.category, Category.POLICY_VIOLATION)
        self.assertEqual(ev.classification, Classification.SUSPECTED_THREAT)

    def test_credential_unavailable_is_configuration_observation(self):
        m = self.monitor()
        self.assertEqual(m.observe(res(ConnectionStatus.CREDENTIAL_UNAVAILABLE)), HealthState.DEGRADED)
        self.assertEqual(self.events()[0].category, Category.CONFIGURATION)

    def test_connectivity_failures_never_produce_suspected_or_confirmed_events(self):
        m = self.monitor(offline_after=2, cooldown=0.0)
        for status in (ConnectionStatus.UNREACHABLE, ConnectionStatus.TIMEOUT, ConnectionStatus.ERROR) * 4:
            m.observe(res(status))
            self.mono.now += 1
        for event in self.events():
            self.assertEqual(event.classification, Classification.OBSERVATION)
            self.assertNotIn(event.category, (Category.SUSPECTED_TAMPERING, Category.POLICY_VIOLATION))

    def test_monitor_never_produces_confirmed_incidents_across_scenarios(self):
        m = self.monitor(offline_after=1, cooldown=0.0)
        sequence = [OP, ConnectionStatus.AUTH_FAILED, ConnectionStatus.UNAUTHORIZED, ConnectionStatus.UNREACHABLE,
                    ConnectionStatus.STREAM_UNAVAILABLE, OP, ConnectionStatus.CREDENTIAL_UNAVAILABLE]
        for status in sequence:
            m.observe(res(status))
            self.mono.now += 10
        self.assertTrue(self.events())
        self.assertFalse([e for e in self.events() if e.classification is Classification.CONFIRMED_INCIDENT])


class ThresholdAndSuppressionTests(HealthTestBase):
    def test_transition_events_only_not_per_repeated_failure(self):
        m = self.monitor(offline_after=5, cooldown=0.0)
        for _ in range(4):
            m.observe(res(ConnectionStatus.UNREACHABLE))
            self.mono.now += 1
        self.assertEqual(len(self.events()), 1, "identical repeated degraded state must not re-emit")

    def test_cooldown_suppresses_flapping_events_and_counts_them(self):
        m = self.monitor(offline_after=1, cooldown=60.0)
        m.observe(res(ConnectionStatus.UNREACHABLE))  # offline event
        m.observe(res(OP))                             # recovery event (different category)
        m.observe(res(ConnectionStatus.UNREACHABLE))   # offline again within cooldown -> suppressed
        connectivity = [e for e in self.events() if e.category is Category.CONNECTIVITY]
        self.assertEqual(len(connectivity), 1)
        self.assertGreaterEqual(m.suppressed_events, 1)

    def test_event_emitted_again_after_cooldown_expires(self):
        m = self.monitor(offline_after=1, cooldown=60.0)
        m.observe(res(ConnectionStatus.UNREACHABLE))
        m.observe(res(OP))
        self.mono.now += 61  # monotonic time, not wall time
        m.observe(res(ConnectionStatus.UNREACHABLE))
        connectivity = [e for e in self.events() if e.category is Category.CONNECTIVITY]
        self.assertEqual(len(connectivity), 2)

    def test_cooldown_is_per_camera(self):
        self.registry.add({
            "camera_id": "gate-02", "display_name": "Gate", "ip": "192.168.10.30", "port": 554,
            "stream_path": "/live", "manufacturer": "X", "model": "Y", "credential_ref": "gate-02-admin", "enabled": True,
        })
        m = self.monitor(offline_after=1, cooldown=600.0)
        m.observe(res(ConnectionStatus.UNREACHABLE, "lobby-01"))
        m.observe(res(ConnectionStatus.UNREACHABLE, "gate-02"))
        self.assertEqual(len([e for e in self.events() if e.category is Category.CONNECTIVITY]), 2)


class PollingTests(HealthTestBase):
    def test_poll_once_queries_enabled_cameras_and_marks_connecting(self):
        seen = {}

        def on_connect(camera_id):
            seen["health_during_attempt"] = self.registry.get(camera_id).health

        manager = StubManager([res(OP)], on_connect=on_connect)
        m = self.monitor(manager)
        results = m.poll_once()
        self.assertEqual(results["lobby-01"], HealthState.ONLINE)
        self.assertEqual(seen["health_during_attempt"], "connecting")
        self.assertEqual(manager.calls, ["lobby-01"])

    def test_disabled_camera_is_not_contacted_during_poll(self):
        self.registry.update("lobby-01", {"enabled": False})
        manager = StubManager([])
        m = self.monitor(manager)
        results = m.poll_once()
        self.assertEqual(results["lobby-01"], HealthState.DISABLED)
        self.assertEqual(manager.calls, [])

    def test_camera_removed_during_poll_is_skipped(self):
        registry = self.registry

        def remove(camera_id):
            registry.remove(camera_id)

        m = self.monitor(StubManager([res(OP)], on_connect=remove))
        self.assertEqual(m.poll_once(), {})

    def test_snapshot_for_unknown_camera_is_neutral(self):
        self.assertEqual(self.monitor().snapshot("nobody")["health"], HealthState.UNKNOWN.value)


class ServiceLifecycleTests(HealthTestBase):
    def test_service_polls_then_stops_and_calls_shutdown_hook(self):
        polled = threading.Event()

        class Counting(StubManager):
            def connect(self, camera_id):
                polled.set()
                return res(OP)

        manager = Counting()
        m = self.monitor(manager)
        service = HealthMonitorService(m, interval_seconds=1.0, shutdown_hook=manager.shutdown)
        service.start()
        self.assertTrue(polled.wait(5.0), "monitor should poll immediately on start")
        self.assertTrue(service.running)
        self.assertTrue(service.stop())
        self.assertTrue(manager.shut)
        self.assertFalse(service.running)

    def test_double_start_refused_and_stop_is_idempotent(self):
        m = self.monitor(StubManager())
        service = HealthMonitorService(m, interval_seconds=1.0)
        service.start()
        with self.assertRaises(RuntimeError):
            service.start()
        self.assertTrue(service.stop())
        self.assertTrue(service.stop())

    def test_interval_bounds_enforced(self):
        m = self.monitor(StubManager())
        for bad in (0.1, 0, 4000):
            with self.subTest(interval=bad), self.assertRaises(ValueError):
                HealthMonitorService(m, interval_seconds=bad)

    def test_poll_exception_does_not_kill_the_loop(self):
        calls = threading.Event()

        class Flaky(StubManager):
            def connect(self, camera_id):
                calls.set()
                raise RuntimeError("boom")

        m = self.monitor(Flaky())
        service = HealthMonitorService(m, interval_seconds=1.0)
        with self.assertLogs("securevision.health", level="ERROR") as captured:
            service.start()
            self.assertTrue(calls.wait(5.0))
            service.stop()
        self.assertTrue(any("RuntimeError" in line for line in captured.output))
        self.assertFalse(any("boom" in line for line in captured.output), "exception message must not be logged")


if __name__ == "__main__":
    unittest.main()
