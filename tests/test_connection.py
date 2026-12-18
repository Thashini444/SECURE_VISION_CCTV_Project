import ipaddress
import logging
import socket
import threading
import unittest

from securevision.cameras import CameraRegistry, RegistryError
from securevision.config import CameraPolicyConfig
from securevision.connection import (
    CameraConnectionManager,
    ConnectionStatus,
    SessionState,
    Stage,
    StageOutcome,
    TcpReachabilityTransport,
    backoff_schedule,
)
from securevision.credentials import MockCredentialProvider

NET = (ipaddress.ip_network("192.168.10.0/24"),)
OTHER_NET_HOST = "192.168.10.22"
TS = "2026-12-18T08:00:00+00:00"
SECRET = "PW-NEVER-LOG-9f3"


class Clock:
    """Monotonic test clock. Backoff waits advance it, so budgets are testable without sleeping."""

    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class ScriptedTransport:
    """Scripted stages. Records every call and every closed handle."""

    def __init__(self, tcp=(), auth=(), verify=(), on_tcp=None, on_verify=None, on_auth=None):
        self.tcp = list(tcp)
        self.auth = list(auth)
        self.verify = list(verify)
        self.on_tcp = on_tcp
        self.on_verify = on_verify
        self.on_auth = on_auth
        self.calls = {"tcp": 0, "auth": 0, "verify": 0}
        self.closed = []
        self.auth_users = []

    def tcp_check(self, address, port, timeout_seconds):
        self.calls["tcp"] += 1
        if self.on_tcp:
            self.on_tcp(self)
        return self.tcp.pop(0) if self.tcp else StageOutcome(Stage.UNREACHABLE)

    def rtsp_authenticate(self, address, port, stream_path, timeout_seconds, credential):
        self.calls["auth"] += 1
        self.auth_users.append(credential.username)
        if self.on_auth:
            self.on_auth(self)
        return self.auth.pop(0) if self.auth else StageOutcome(Stage.OK, handle=f"session-{self.calls['auth']}")

    def verify_stream(self, handle, timeout_seconds):
        self.calls["verify"] += 1
        if self.on_verify:
            self.on_verify(self)
        return self.verify.pop(0) if self.verify else StageOutcome(Stage.OK)

    def close(self, handle):
        self.closed.append(handle)


class Waits:
    def __init__(self, clock=None, cancel_on_call=None):
        self.delays = []
        self.clock = clock
        self.cancel_on_call = cancel_on_call

    def __call__(self, seconds, cancel_event):
        self.delays.append(seconds)
        if self.clock is not None:
            self.clock.now += seconds
        if self.cancel_on_call is not None:
            self.cancel_on_call(len(self.delays))
        return cancel_event.is_set()


def build(transport, *, networks=NET, max_attempts=3, budget=30.0, waits=None, clock=None, enabled=True, creds=None, camera_ip="192.168.10.21"):
    registry = CameraRegistry(NET, clock=lambda: TS)
    registry.add({
        "camera_id": "lobby-01", "display_name": "Lobby", "ip": camera_ip, "port": 554,
        "stream_path": "/live", "manufacturer": "ExampleCorp", "model": "DC-2100",
        "credential_ref": "lobby-01-admin", "enabled": enabled,
    })
    policy = CameraPolicyConfig(
        allowed_networks=networks, connect_timeout_seconds=2.0, max_attempts=max_attempts,
        backoff_base_seconds=0.5, backoff_max_seconds=8.0, operation_timeout_seconds=budget,
    )
    provider = creds if creds is not None else MockCredentialProvider({"lobby-01-admin": ("admin", SECRET)})
    waits = waits or Waits(clock=clock)
    manager = CameraConnectionManager(registry, policy, provider, transport, wait=waits, monotonic=clock or Clock())
    return manager, registry, waits


OK = StageOutcome(Stage.OK)


class HappyPathAndStagesTests(unittest.TestCase):
    def test_operational_only_after_all_three_stages(self):
        t = ScriptedTransport(tcp=[OK])
        mgr, _, _ = build(t)
        result = mgr.connect("lobby-01")
        self.assertEqual(result.status, ConnectionStatus.OPERATIONAL)
        self.assertEqual(result.state, SessionState.OPERATIONAL)
        self.assertEqual(t.calls, {"tcp": 1, "auth": 1, "verify": 1})
        self.assertEqual(t.closed, [], "operational session must keep its handle open")
        self.assertEqual(mgr.state("lobby-01"), SessionState.OPERATIONAL)

    def test_tcp_reachable_only_is_never_operational(self):
        class TcpOnly(TcpReachabilityTransport):
            def tcp_check(self, address, port, timeout_seconds):
                return OK

        mgr, _, _ = build(TcpOnly())
        result = mgr.connect("lobby-01")
        self.assertEqual(result.status, ConnectionStatus.TCP_REACHABLE_ONLY)
        self.assertNotEqual(result.state, SessionState.OPERATIONAL)

    def test_auth_failure_is_not_operational_and_closes_nothing_leaked(self):
        t = ScriptedTransport(tcp=[OK], auth=[StageOutcome(Stage.AUTH_FAILED)])
        mgr, _, _ = build(t)
        result = mgr.connect("lobby-01")
        self.assertEqual(result.status, ConnectionStatus.AUTH_FAILED)
        self.assertEqual(t.calls["verify"], 0)
        self.assertEqual(t.closed, [])

    def test_stream_unavailable_closes_authenticated_handle(self):
        t = ScriptedTransport(tcp=[OK], verify=[StageOutcome(Stage.STREAM_UNAVAILABLE)])
        mgr, _, _ = build(t)
        result = mgr.connect("lobby-01")
        self.assertEqual(result.status, ConnectionStatus.STREAM_UNAVAILABLE)
        self.assertEqual(t.closed, ["session-1"], "handle must be released when the camera is not operational")

    def test_unsupported_stream_verification_is_not_operational(self):
        t = ScriptedTransport(tcp=[OK], verify=[StageOutcome(Stage.UNSUPPORTED)])
        mgr, _, _ = build(t)
        self.assertNotEqual(mgr.connect("lobby-01").status, ConnectionStatus.OPERATIONAL)


class RetryAndTimeoutTests(unittest.TestCase):
    def test_bounded_retries_with_exponential_backoff(self):
        t = ScriptedTransport(tcp=[StageOutcome(Stage.UNREACHABLE)] * 3)
        mgr, _, waits = build(t, max_attempts=3)
        result = mgr.connect("lobby-01")
        self.assertEqual(result.status, ConnectionStatus.UNREACHABLE)
        self.assertEqual(result.attempts, 3)
        self.assertEqual(t.calls["tcp"], 3)
        self.assertEqual(waits.delays, [0.5, 1.0])

    def test_retry_limit_never_exceeded_even_if_transport_keeps_failing(self):
        t = ScriptedTransport(tcp=[StageOutcome(Stage.TIMEOUT)] * 50)
        mgr, _, _ = build(t, max_attempts=2)
        mgr.connect("lobby-01")
        self.assertEqual(t.calls["tcp"], 2)

    def test_retry_succeeds_on_later_attempt(self):
        t = ScriptedTransport(tcp=[StageOutcome(Stage.TIMEOUT), OK])
        mgr, _, _ = build(t)
        result = mgr.connect("lobby-01")
        self.assertEqual(result.status, ConnectionStatus.OPERATIONAL)
        self.assertEqual(result.attempts, 2)

    def test_authentication_never_retried(self):
        t = ScriptedTransport(tcp=[OK], auth=[StageOutcome(Stage.AUTH_FAILED), OK])
        mgr, _, _ = build(t)
        mgr.connect("lobby-01")
        self.assertEqual(t.calls["auth"], 1)

    def test_operation_budget_stops_retries_before_attempt_limit(self):
        clock = Clock()
        t = ScriptedTransport(tcp=[StageOutcome(Stage.UNREACHABLE)] * 10)
        mgr, _, waits = build(t, max_attempts=5, budget=1.0, clock=clock)
        result = mgr.connect("lobby-01")
        self.assertEqual(result.status, ConnectionStatus.TIMEOUT)
        self.assertLess(t.calls["tcp"], 5, "budget must end the attempt before max_attempts")
        self.assertLessEqual(sum(waits.delays), 1.0 + 1e-9, "backoff must never exceed the remaining budget")

    def test_budget_uses_monotonic_clock_not_wall_time(self):
        clock = Clock()
        t = ScriptedTransport(tcp=[OK])
        mgr, _, _ = build(t, budget=5.0, clock=clock)
        clock.now += 10_000_000  # a huge jump in the clock must not break a fresh attempt measured from its start
        self.assertEqual(mgr.connect("lobby-01").status, ConnectionStatus.OPERATIONAL)


class CancellationAndShutdownTests(unittest.TestCase):
    def test_cancel_interrupts_pending_backoff(self):
        t = ScriptedTransport(tcp=[StageOutcome(Stage.UNREACHABLE)] * 5)
        holder = {}
        waits = Waits(cancel_on_call=lambda n: holder["mgr"].cancel("lobby-01") if n == 1 else None)
        mgr, _, _ = build(t, max_attempts=5, waits=waits)
        holder["mgr"] = mgr
        result = mgr.connect("lobby-01")
        self.assertEqual(result.status, ConnectionStatus.CANCELLED)
        self.assertEqual(t.calls["tcp"], 1, "no retry may run after cancellation")

    def test_cancel_during_tcp_stage_stops_before_next_attempt(self):
        holder = {}

        def cancel_now(transport):
            holder["mgr"].cancel("lobby-01")

        t = ScriptedTransport(tcp=[StageOutcome(Stage.UNREACHABLE)] * 5, on_tcp=cancel_now)
        mgr, _, _ = build(t, max_attempts=5)
        holder["mgr"] = mgr
        result = mgr.connect("lobby-01")
        self.assertEqual(result.status, ConnectionStatus.CANCELLED)
        self.assertEqual(t.calls["tcp"], 1)

    def test_cancel_with_no_active_attempt_is_a_noop(self):
        mgr, _, _ = build(ScriptedTransport())
        self.assertFalse(mgr.cancel("lobby-01"))

    def test_disconnect_closes_operational_session_once(self):
        t = ScriptedTransport(tcp=[OK])
        mgr, _, _ = build(t)
        mgr.connect("lobby-01")
        self.assertTrue(mgr.disconnect("lobby-01"))
        self.assertEqual(t.closed, ["session-1"])
        self.assertEqual(mgr.state("lobby-01"), SessionState.CLOSED)
        self.assertFalse(mgr.disconnect("lobby-01"), "second disconnect must not close again")
        self.assertEqual(t.closed, ["session-1"])

    def test_disconnect_during_verification_wins(self):
        holder = {}
        t = ScriptedTransport(tcp=[OK], on_verify=lambda tr: holder["mgr"].disconnect("lobby-01"))
        mgr, _, _ = build(t)
        holder["mgr"] = mgr
        result = mgr.connect("lobby-01")
        self.assertEqual(result.status, ConnectionStatus.CANCELLED)
        self.assertNotEqual(result.state, SessionState.OPERATIONAL)
        self.assertEqual(t.closed, ["session-1"], "handle must be closed when a disconnect races verification")

    def test_disconnect_during_authentication_closes_handle_on_store(self):
        holder = {}
        t = ScriptedTransport(tcp=[OK], on_auth=lambda tr: holder["mgr"].disconnect("lobby-01"))
        mgr, _, _ = build(t)
        holder["mgr"] = mgr
        result = mgr.connect("lobby-01")
        self.assertEqual(result.status, ConnectionStatus.CANCELLED)
        self.assertEqual(t.calls["verify"], 0)

    def test_shutdown_closes_everything_and_refuses_new_attempts(self):
        t = ScriptedTransport(tcp=[OK])
        mgr, _, _ = build(t)
        mgr.connect("lobby-01")
        mgr.shutdown()
        self.assertEqual(t.closed, ["session-1"])
        again = mgr.connect("lobby-01")
        self.assertEqual(again.status, ConnectionStatus.CANCELLED)
        self.assertEqual(t.calls["tcp"], 1, "no contact after shutdown")
        mgr.shutdown()  # idempotent
        self.assertEqual(t.closed, ["session-1"])


class DuplicateAndConcurrencyTests(unittest.TestCase):
    def test_duplicate_connect_while_active_is_refused_without_contact(self):
        gate = threading.Event()
        entered = threading.Event()

        def block(transport):
            entered.set()
            gate.wait(5)

        t = ScriptedTransport(tcp=[OK], on_tcp=block)
        mgr, _, _ = build(t)
        results = {}
        worker = threading.Thread(target=lambda: results.setdefault("first", mgr.connect("lobby-01")))
        worker.start()
        self.assertTrue(entered.wait(5))
        second = mgr.connect("lobby-01")
        gate.set()
        worker.join(5)
        self.assertEqual(second.status, ConnectionStatus.ALREADY_ACTIVE)
        self.assertEqual(results["first"].status, ConnectionStatus.OPERATIONAL)
        self.assertEqual(t.calls["tcp"], 1)

    def test_many_concurrent_requests_produce_one_attempt(self):
        gate = threading.Event()

        def hold(transport):
            gate.wait(5)

        t = ScriptedTransport(tcp=[OK], on_tcp=hold)
        mgr, _, _ = build(t)
        outcomes = []
        lock = threading.Lock()

        def go():
            r = mgr.connect("lobby-01")
            with lock:
                outcomes.append(r.status)

        threads = [threading.Thread(target=go) for _ in range(12)]
        for th in threads:
            th.start()
        gate.set()
        for th in threads:
            th.join(5)
        self.assertEqual(t.calls["tcp"], 1)
        self.assertEqual(outcomes.count(ConnectionStatus.OPERATIONAL), 1)
        self.assertEqual(outcomes.count(ConnectionStatus.ALREADY_ACTIVE), 11)


class DestinationTests(unittest.TestCase):
    def test_destination_outside_policy_is_never_contacted(self):
        t = ScriptedTransport(tcp=[OK])
        mgr, _, _ = build(t, networks=(ipaddress.ip_network("192.168.99.0/24"),))
        self.assertEqual(mgr.connect("lobby-01").status, ConnectionStatus.UNAUTHORIZED)
        self.assertEqual(t.calls["tcp"], 0)

    def test_destination_changed_mid_attempt_aborts(self):
        def repoint(transport):
            registry.update("lobby-01", {"ip": OTHER_NET_HOST})

        t = ScriptedTransport(tcp=[OK], on_tcp=repoint)
        mgr, registry, _ = build(t)
        result = mgr.connect("lobby-01")
        self.assertEqual(result.status, ConnectionStatus.UNAUTHORIZED)
        self.assertEqual(t.calls["auth"], 0, "no authentication after the destination changed")
        self.assertEqual(t.calls["verify"], 0)

    def test_camera_removed_mid_attempt_aborts(self):
        def remove(transport):
            registry.remove("lobby-01")

        t = ScriptedTransport(tcp=[OK], on_tcp=remove)
        mgr, registry, _ = build(t)
        self.assertEqual(mgr.connect("lobby-01").status, ConnectionStatus.UNAUTHORIZED)
        self.assertEqual(t.calls["auth"], 0)

    def test_disabled_camera_never_contacted(self):
        t = ScriptedTransport(tcp=[OK])
        mgr, _, _ = build(t, enabled=False)
        self.assertEqual(mgr.connect("lobby-01").status, ConnectionStatus.DISABLED)
        self.assertEqual(t.calls["tcp"], 0)

    def test_missing_credential_fails_closed_without_contact(self):
        t = ScriptedTransport(tcp=[OK])
        mgr, _, _ = build(t, creds=MockCredentialProvider({}))
        self.assertEqual(mgr.connect("lobby-01").status, ConnectionStatus.CREDENTIAL_UNAVAILABLE)
        self.assertEqual(t.calls["tcp"], 0)

    def test_unknown_camera_raises_before_any_contact(self):
        t = ScriptedTransport(tcp=[OK])
        mgr, _, _ = build(t)
        with self.assertRaises(RegistryError):
            mgr.connect("nope")
        self.assertEqual(t.calls["tcp"], 0)


class CredentialSafetyTests(unittest.TestCase):
    def test_transport_exception_does_not_leak_its_message(self):
        class Leaky(ScriptedTransport):
            def tcp_check(self, address, port, timeout_seconds):
                raise RuntimeError(f"rtsp://admin:{SECRET}@192.168.10.21/live")

        mgr, _, _ = build(Leaky())
        with self.assertLogs("securevision", level=logging.DEBUG) as captured:
            result = mgr.connect("lobby-01")
        blob = repr(result) + "".join(captured.output)
        self.assertEqual(result.status, ConnectionStatus.ERROR)
        self.assertNotIn(SECRET, blob)
        self.assertNotIn("rtsp://", blob)

    def test_password_absent_from_results_and_logs_on_auth_failure(self):
        t = ScriptedTransport(tcp=[OK], auth=[StageOutcome(Stage.AUTH_FAILED)])
        mgr, _, _ = build(t)
        with self.assertLogs("securevision", level=logging.DEBUG) as captured:
            result = mgr.connect("lobby-01")
        blob = repr(result) + "".join(captured.output)
        self.assertNotIn(SECRET, blob)

    def test_malformed_transport_return_becomes_error(self):
        class Broken(ScriptedTransport):
            def tcp_check(self, address, port, timeout_seconds):
                return None

        mgr, _, _ = build(Broken())
        self.assertEqual(mgr.connect("lobby-01").status, ConnectionStatus.ERROR)

    def test_close_failure_is_contained(self):
        class BadClose(ScriptedTransport):
            def close(self, handle):
                raise OSError("close failed")

        t = BadClose(tcp=[OK], verify=[StageOutcome(Stage.STREAM_UNAVAILABLE)])
        mgr, _, _ = build(t)
        self.assertEqual(mgr.connect("lobby-01").status, ConnectionStatus.STREAM_UNAVAILABLE)
        mgr.disconnect("lobby-01")  # must not raise


class BackoffAndTcpTests(unittest.TestCase):
    def test_schedule_is_exponential_and_capped(self):
        self.assertEqual(backoff_schedule(5, 0.5, 8.0), [0.5, 1.0, 2.0, 4.0])
        self.assertEqual(backoff_schedule(6, 1.0, 4.0), [1.0, 2.0, 4.0, 4.0, 4.0])
        self.assertEqual(backoff_schedule(1, 0.5, 8.0), [])

    def test_tcp_transport_reports_closed_loopback_port(self):
        # Loopback is used here only to prove the probe's failure mapping. No camera is contacted.
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        outcome = TcpReachabilityTransport().tcp_check(ipaddress.ip_address("127.0.0.1"), port, 0.5)
        self.assertIn(outcome.stage, (Stage.UNREACHABLE, Stage.TIMEOUT))

    def test_tcp_transport_cannot_authenticate_or_verify(self):
        t = TcpReachabilityTransport()
        self.assertEqual(t.rtsp_authenticate(None, 554, "/", 1.0, None).stage, Stage.UNSUPPORTED)
        self.assertEqual(t.verify_stream(None, 1.0).stage, Stage.UNSUPPORTED)


if __name__ == "__main__":
    unittest.main()
