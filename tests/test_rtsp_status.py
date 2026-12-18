import unittest

from securevision.connection import ConnectionStatus, SessionState, Stage
from securevision.health import FailureClass, HealthState
from tests.test_health import HealthTestBase, res


class RtspCapableWordingTests(unittest.TestCase):
    def test_distinct_names_and_values(self):
        self.assertEqual(ConnectionStatus.RTSP_CAPABLE.value, "rtsp_capable")
        self.assertEqual(SessionState.RTSP_CAPABLE.value, "rtsp_capable")
        self.assertEqual(Stage.RTSP_CAPABLE.value, "rtsp_capable")
        self.assertNotEqual(ConnectionStatus.RTSP_CAPABLE, ConnectionStatus.OPERATIONAL)
        self.assertNotEqual(SessionState.RTSP_CAPABLE, SessionState.OPERATIONAL)

    def test_operational_is_still_reserved_for_the_ok_stage(self):
        # Existing behaviour unchanged: only a transport that returns Stage.OK for stream verification is operational.
        self.assertEqual(ConnectionStatus.OPERATIONAL.value, "operational")
        self.assertEqual(Stage.OK.value, "ok")


class RtspCapableHealthTests(HealthTestBase):
    def test_rtsp_capable_is_degraded_and_unverified_never_online(self):
        m = self.monitor()
        state = m.observe(res(ConnectionStatus.RTSP_CAPABLE))
        self.assertEqual(state, HealthState.DEGRADED)
        snap = m.snapshot("lobby-01")
        self.assertEqual(snap["failure_class"], FailureClass.UNVERIFIED.value)
        self.assertEqual(snap["consecutive_connectivity_failures"], 0)
        self.assertIsNotNone(snap["last_connected_utc"])
        self.assertIsNone(snap["last_stream_verified_utc"], "no stream was verified")
        self.assertNotEqual(self.registry.get("lobby-01").health, "online")

    def test_rtsp_capable_clears_connectivity_failures_but_not_to_online(self):
        m = self.monitor(offline_after=3)
        for _ in range(3):
            m.observe(res(ConnectionStatus.UNREACHABLE))
        self.assertEqual(self.registry.get("lobby-01").health, "offline")
        self.assertEqual(m.observe(res(ConnectionStatus.RTSP_CAPABLE)), HealthState.DEGRADED)
        self.assertEqual(m.snapshot("lobby-01")["consecutive_connectivity_failures"], 0)


if __name__ == "__main__":
    unittest.main()
