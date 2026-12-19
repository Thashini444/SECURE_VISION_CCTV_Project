"""Phase 05: RTSP SETUP/PLAY/TEARDOWN and video-frame verification, against the fake camera on 127.0.0.1 only."""

import io
import ipaddress
import logging
import unittest
from contextlib import redirect_stderr, redirect_stdout

from securevision.cameras import CameraRegistry
from securevision.config import CameraPolicyConfig
from securevision.connection import CameraConnectionManager, ConnectionStatus, SessionState, Stage
from securevision.credentials import Credential, MockCredentialProvider
from securevision.health import FailureClass, HealthState
from securevision.rtsp import (
    H264FrameVerifier,
    RtpPacket,
    RtspProbeHandle,
    RtspProtocolError,
    RtspResponse,
    RtspTransport,
    VideoTrack,
    check_interleaved_transport,
    parse_rtp,
    parse_session,
    parse_video_track,
    resolve_control,
)
from tests import fake_rtsp_camera as fake
from tests.fake_rtsp_camera import FAKE_PASSWORD, FAKE_USER, FakeRtspCamera, closed_port, interleave, rtp_packet
from tests.test_health import HealthTestBase
from tests.test_rtsp import GOOD, LOOPBACK, REFUSAL_TIMEOUT, LoopbackRedirect

PT = 96


def pkt(seq, ts, payload, marker=False, pt=PT, ssrc=1):
    return RtpPacket(marker, pt, seq, ts, ssrc, payload)


IDR_SINGLE = bytes([0x65]) + bytes(20)
P_SINGLE = bytes([0x41]) + bytes(20)
SPS_ONLY = bytes([0x67, 0x42, 0x00, 0x1E])


class RtpParserTests(unittest.TestCase):
    def test_valid_packet(self):
        raw = rtp_packet(7, 9000, IDR_SINGLE, marker=True)
        p = parse_rtp(raw)
        self.assertEqual((p.marker, p.payload_type, p.sequence, p.timestamp, p.ssrc, p.payload), (True, 96, 7, 9000, fake.SSRC, IDR_SINGLE))

    def test_csrc_extension_and_padding(self):
        base = bytearray(rtp_packet(1, 2, b"\x65abc"))
        base[0] |= 0x02  # two CSRCs
        raw = bytes(base[:12]) + bytes(8) + bytes(base[12:])
        self.assertEqual(parse_rtp(raw).payload, b"\x65abc")
        ext = bytearray(rtp_packet(1, 2, b"\x65abc")); ext[0] |= 0x10
        raw = bytes(ext[:12]) + b"\xbe\xde\x00\x01" + bytes(4) + bytes(ext[12:])
        self.assertEqual(parse_rtp(raw).payload, b"\x65abc")
        pad = bytearray(rtp_packet(1, 2, b"\x65abc")); pad[0] |= 0x20
        self.assertEqual(parse_rtp(bytes(pad) + b"\x00\x00\x03").payload, b"\x65abc")

    def test_malformed_packets_rejected(self):
        good = rtp_packet(1, 2, b"\x65abc")
        bad = [b"", good[:11], rtp_packet(1, 2, b"\x65", version=1), rtp_packet(1, 2, b"\x65", version=3), good[:12],
               bytes([good[0] | 0x0F]) + good[1:14]]  # 15 CSRCs promised, none present
        pad_zero = bytearray(good); pad_zero[0] |= 0x20
        bad += [bytes(pad_zero) + b"\x00", bytes(pad_zero) + b"\xff"]
        ext_short = bytearray(good); ext_short[0] |= 0x10
        bad.append(bytes(ext_short[:14]))
        for raw in bad:
            with self.assertRaises(RtspProtocolError, msg=raw[:16]):
                parse_rtp(raw)


class FrameVerifierTests(unittest.TestCase):
    def feed_all(self, packets):
        v = H264FrameVerifier(PT)
        return [v.feed(p) for p in packets]

    def test_single_nal_idr_with_marker_is_a_frame(self):
        self.assertEqual(self.feed_all([pkt(0, 0, IDR_SINGLE, True)]), [True])

    def test_p_slice_is_a_frame_too(self):
        self.assertEqual(self.feed_all([pkt(0, 0, P_SINGLE, True)]), [True])

    def test_fu_a_fragmented_idr_with_stap_a_parameter_sets(self):
        frags = fake.fu_a_fragments(fake.IDR)
        packets = [pkt(0, 0, fake.STAP_A)] + [pkt(i + 1, 0, f, marker=(i == len(frags) - 1)) for i, f in enumerate(frags)]
        self.assertEqual(self.feed_all(packets), [False] * (len(packets) - 1) + [True])

    def test_parameter_sets_only_is_not_a_frame_and_verification_continues(self):
        v = H264FrameVerifier(PT)
        self.assertFalse(v.feed(pkt(0, 0, SPS_ONLY, True)))
        self.assertTrue(v.feed(pkt(1, 3000, IDR_SINGLE, True)))

    def test_no_marker_means_no_frame_yet(self):
        self.assertEqual(self.feed_all([pkt(0, 0, IDR_SINGLE, False)]), [False])

    def test_sequence_wraps_at_65535(self):
        v = H264FrameVerifier(PT)
        self.assertTrue(v.feed(pkt(65535, 0, IDR_SINGLE, True)))
        self.assertTrue(v.feed(pkt(0, 3000, P_SINGLE, True)))

    def test_rejections(self):
        frags = fake.fu_a_fragments(fake.IDR)
        cases = {
            "sequence gap": [pkt(0, 0, SPS_ONLY), pkt(2, 0, IDR_SINGLE, True)],
            "duplicate sequence": [pkt(0, 0, SPS_ONLY), pkt(0, 0, IDR_SINGLE, True)],
            "wrong payload type": [pkt(0, 0, IDR_SINGLE, True, pt=97)],
            "ssrc change": [pkt(0, 0, SPS_ONLY, ssrc=1), pkt(1, 0, IDR_SINGLE, True, ssrc=2)],
            "timestamp changes before marker": [pkt(0, 0, SPS_ONLY), pkt(1, 3000, IDR_SINGLE, True)],
            "forbidden bit": [pkt(0, 0, bytes([0xE5]) + bytes(5), True)],
            "reserved nal type 0": [pkt(0, 0, bytes([0x00]) + bytes(5), True)],
            "unsupported nal type 25": [pkt(0, 0, bytes([0x19]) + bytes(5), True)],
            "FU-B type 29": [pkt(0, 0, bytes([0x1D]) + bytes(5), True)],
            "fu without start": [pkt(0, 0, frags[1], True)],
            "fu restart": [pkt(0, 0, frags[0]), pkt(1, 0, frags[0])],
            "fu start and end": [pkt(0, 0, bytes([0x7C, 0xC5]) + bytes(5), True)],
            "fu reserved bit": [pkt(0, 0, bytes([0x7C, 0xA5]) + bytes(5), True)],
            "fu too short": [pkt(0, 0, bytes([0x7C, 0x85]), True)],
            "marker inside fragment": [pkt(0, 0, frags[0], True)],
            "nal inside fragment": [pkt(0, 0, frags[0]), pkt(1, 0, IDR_SINGLE, True)],
            "stap size overruns": [pkt(0, 0, bytes([0x18, 0x00, 0x20]) + bytes(4), True)],
            "stap zero size": [pkt(0, 0, bytes([0x18, 0x00, 0x00]), True)],
            "stap truncated size": [pkt(0, 0, bytes([0x18, 0x00]), True)],
            "stap nested fu": [pkt(0, 0, bytes([0x18, 0x00, 0x02, 0x7C, 0x85]), True)],
            "stap empty": [pkt(0, 0, bytes([0x18]), True)],
        }
        for name, packets in cases.items():
            with self.assertRaises(RtspProtocolError, msg=name):
                self.feed_all(packets)

    def test_frame_size_is_capped(self):
        v = H264FrameVerifier(PT)
        big = bytes([0x65]) + bytes(60000)
        with self.assertRaises(RtspProtocolError):
            for i in range(60):
                v.feed(pkt(i, 0, big, False))


class SdpAndControlTests(unittest.TestCase):
    def resp(self, body):
        return RtspResponse(200, "OK", {"content-type": ["application/sdp"]}, body.encode())

    def test_video_track(self):
        t = parse_video_track(self.resp(fake.SDP))
        self.assertEqual(t, VideoTrack(96, "H264", "track1"))

    def test_other_codecs_and_layouts(self):
        self.assertEqual(parse_video_track(self.resp(fake.SDP_H265)).codec, "H265")
        self.assertIsNone(parse_video_track(self.resp(fake.SDP_NO_VIDEO)))
        two = "v=0\r\nm=audio 0 RTP/AVP 0\r\na=control:a\r\nm=video 0 RTP/AVP 98\r\na=rtpmap:98 H264/90000\r\na=control:v\r\n"
        self.assertEqual(parse_video_track(self.resp(two)), VideoTrack(98, "H264", "v"))
        self.assertEqual(parse_video_track(self.resp("v=0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/48000\r\n")).codec, "")
        self.assertIsNone(parse_video_track(self.resp("v=0\r\nm=video 0 RTP/SAVP 96\r\n")))  # secure profile: unsupported
        self.assertIsNone(parse_video_track(self.resp("v=0\r\nm=video 0 RTP/AVP 999\r\n")))
        self.assertIsNone(parse_video_track(RtspResponse(200, "OK", {}, b"\xff\xfe")))

    def test_control_resolution(self):
        base = "rtsp://192.168.10.21:554/live"
        self.assertEqual(resolve_control(base, None), base)
        self.assertEqual(resolve_control(base, "*"), base)
        self.assertEqual(resolve_control(base, "track1"), base + "/track1")
        self.assertEqual(resolve_control(base + "/", "track1"), base + "/track1")
        self.assertEqual(resolve_control(base, "/other/track2"), "rtsp://192.168.10.21:554/other/track2")
        self.assertEqual(resolve_control(base, base + "/trackID=1"), base + "/trackID=1")

    def test_control_cannot_redirect_the_probe(self):
        base = "rtsp://192.168.10.21:554/live"
        for control in ("rtsp://203.0.113.9:554/live/track1", "rtsp://192.168.10.22:554/live", "rtsp://192.168.10.21:5540/x",
                        "rtsp://192.168.10.21:554@evil.example/x", "rtsp://192.168.10.21:554/../x", "../track1",
                        "http://x/y", "a b", "track1?x=1", "track1#f", "a" * 200, "t\r\nX: y", "rtsp://192.168.10.21:554.evil/x"):
            with self.assertRaises(ValueError, msg=control):
                resolve_control(base, control)

    def test_session_and_transport_headers(self):
        ok = RtspResponse(200, "OK", {"session": ["ABC123;timeout=60"], "transport": ["RTP/AVP/TCP;unicast;interleaved=0-1"]})
        self.assertEqual(parse_session(ok), "ABC123")
        check_interleaved_transport(ok)
        for value in ("", "bad session", "a" * 80, ";timeout=1", "x\x00y"):
            with self.assertRaises(RtspProtocolError, msg=value):
                parse_session(RtspResponse(200, "OK", {"session": [value]}))
        for value in ("RTP/AVP;unicast;client_port=1-2", "RTP/AVP/TCP;unicast;interleaved=2-3", ""):
            with self.assertRaises(RtspProtocolError, msg=value):
                check_interleaved_transport(RtspResponse(200, "OK", {"transport": [value]}))


class MediaTransportTests(unittest.TestCase):
    """The adapter with media verification ON against each fake-camera scenario."""

    def run_probe(self, scenario, *, credential=GOOD, basic=True, media=True, verify_timeout=3.0):
        with FakeRtspCamera(scenario) as cam:
            t = RtspTransport(allow_basic_auth=basic, verify_media=media)
            auth = t.rtsp_authenticate(LOOPBACK, cam.port, "/live", 3.0, credential)
            verified = t.verify_stream(auth.handle, verify_timeout) if auth.stage is Stage.OK else None
            handle = auth.handle
            return auth, verified, cam, handle

    def methods(self, cam):
        return [r.method for r in cam.seen()]

    def test_success_one_valid_frame(self):
        auth, verified, cam, handle = self.run_probe(fake.REACHABLE)
        self.assertEqual(auth.stage, Stage.OK)
        self.assertEqual(verified.stage, Stage.OK)
        self.assertEqual(self.methods(cam), ["OPTIONS", "DESCRIBE", "SETUP", "PLAY", "TEARDOWN"])
        self.assertEqual(cam.credentialed(), [], "an anonymous camera must never be sent credentials")
        self.assertEqual(cam.teardowns, 1)
        self.assertTrue(handle.closed)
        self.assertIsNone(handle.exchange)

    def test_success_with_authentication_sends_credentials_only_after_the_challenge(self):
        auth, verified, cam, handle = self.run_probe(fake.AUTH_SUCCESS)
        self.assertEqual(verified.stage, Stage.OK)
        self.assertEqual(self.methods(cam), ["OPTIONS", "DESCRIBE", "DESCRIBE", "SETUP", "PLAY", "TEARDOWN"])
        self.assertFalse(cam.seen("OPTIONS")[0].has_authorization)
        self.assertFalse(cam.seen("DESCRIBE")[0].has_authorization)
        self.assertTrue(all(r.authorization_ok for r in cam.credentialed()))
        self.assertEqual([r.method for r in cam.credentialed()], ["DESCRIBE", "SETUP", "PLAY", "TEARDOWN"])
        self.assertIsNone(handle.authorization, "the credential is dropped when the probe ends")

    def test_default_keeps_phase_04_behaviour_and_sends_no_media_requests(self):
        auth, verified, cam, handle = self.run_probe(fake.REACHABLE, media=False)
        self.assertEqual(verified.stage, Stage.RTSP_CAPABLE)
        self.assertEqual(self.methods(cam), ["OPTIONS", "DESCRIBE"])
        self.assertIsNone(handle.exchange)

    def test_authentication_failure_at_describe_never_reaches_media(self):
        auth, verified, cam, _ = self.run_probe(fake.AUTH_FAILURE)
        self.assertEqual(auth.stage, Stage.AUTH_FAILED)
        self.assertIsNone(verified)
        self.assertEqual(self.methods(cam), ["OPTIONS", "DESCRIBE", "DESCRIBE"])
        self.assertEqual(len(cam.credentialed()), 1)

    def test_authentication_rejected_on_setup_is_final(self):
        auth, verified, cam, handle = self.run_probe(fake.AUTH_SETUP_REJECTED)
        self.assertEqual(auth.stage, Stage.OK)
        self.assertEqual(verified.stage, Stage.AUTH_FAILED)
        self.assertEqual([r.method for r in cam.credentialed()], ["DESCRIBE", "SETUP"], "SETUP is tried once, never retried")
        self.assertNotIn("PLAY", self.methods(cam))
        self.assertTrue(handle.closed)

    def test_setup_demanding_credentials_that_were_never_sent_stays_sdp_only(self):
        auth, verified, cam, _ = self.run_probe(fake.SETUP_AUTH_REQUIRED)
        self.assertEqual(verified.stage, Stage.RTSP_CAPABLE)
        self.assertEqual(cam.credentialed(), [])

    def test_timeout_waiting_for_a_frame(self):
        auth, verified, cam, handle = self.run_probe(fake.MEDIA_NO_FRAMES, verify_timeout=0.7)
        self.assertEqual(verified.stage, Stage.TIMEOUT)
        self.assertTrue(handle.closed)
        self.assertEqual(cam.credentialed(), [])

    def test_malformed_rtp_is_rejected(self):
        for scenario in (fake.MEDIA_BAD_RTP, fake.MEDIA_BAD_NAL, fake.MEDIA_SEQ_GAP, fake.MEDIA_WRONG_PT, fake.MEDIA_FU_NO_START):
            with self.subTest(scenario):
                auth, verified, cam, handle = self.run_probe(scenario)
                self.assertEqual(verified.stage, Stage.ERROR)
                self.assertTrue(handle.closed)

    def test_disconnect_in_the_middle_of_a_frame(self):
        auth, verified, cam, handle = self.run_probe(fake.MEDIA_DISCONNECT)
        self.assertEqual(verified.stage, Stage.ERROR)
        self.assertTrue(handle.closed)

    def test_unsupported_setup_codec_or_session_fall_back_to_sdp_only(self):
        _, verified, cam, _ = self.run_probe(fake.SETUP_UNSUPPORTED)
        self.assertEqual(verified.stage, Stage.RTSP_CAPABLE)
        self.assertEqual(self.methods(cam)[-1], "SETUP")
        _, verified, cam, handle = self.run_probe(fake.SDP_UNSUPPORTED_CODEC)
        self.assertEqual(verified.stage, Stage.RTSP_CAPABLE)
        self.assertNotIn("SETUP", self.methods(cam))
        self.assertIsNone(handle.exchange)

    def test_digest_and_basic_disabled_still_send_nothing_with_media_on(self):
        for scenario, basic in ((fake.DIGEST_ONLY, True), (fake.AUTH_SUCCESS, False)):
            auth, _, cam, _ = self.run_probe(scenario, basic=basic)
            self.assertEqual(auth.stage, Stage.UNSUPPORTED)
            self.assertEqual(cam.credentialed(), [])
            self.assertNotIn("SETUP", self.methods(cam))

    def test_close_releases_an_unverified_handle_and_is_idempotent(self):
        with FakeRtspCamera(fake.REACHABLE) as cam:
            t = RtspTransport(verify_media=True)
            auth = t.rtsp_authenticate(LOOPBACK, cam.port, "/live", 3.0, GOOD)
            handle = auth.handle
            self.assertIsNotNone(handle.exchange)
            t.close(handle)
            t.close(handle)
            self.assertTrue(handle.closed)
            self.assertIsNone(handle.exchange)
            self.assertEqual(t.verify_stream(handle, 1.0).stage, Stage.ERROR)
            self.assertEqual(cam.teardowns, 0, "no session was set up, so there is nothing to tear down")

    def test_frames_are_not_kept(self):
        auth, verified, cam, handle = self.run_probe(fake.REACHABLE)
        for value in vars(handle).values():
            self.assertNotIsInstance(value, (bytes, bytearray))

    def test_credentials_never_in_logs_output_or_handle_repr(self):
        out, err = io.StringIO(), io.StringIO()
        previous = logging.root.manager.disable
        logging.disable(logging.NOTSET)
        self.addCleanup(logging.disable, previous)
        with self.assertLogs("securevision", level="DEBUG") as logs, redirect_stdout(out), redirect_stderr(err):
            logging.getLogger("securevision.rtsp").warning("sentinel so assertLogs has a record")
            reprs = []
            for scenario in (fake.AUTH_SUCCESS, fake.AUTH_SETUP_REJECTED, fake.MEDIA_BAD_RTP, fake.MEDIA_DISCONNECT, fake.MEDIA_NO_FRAMES):
                with FakeRtspCamera(scenario) as cam:
                    t = RtspTransport(allow_basic_auth=True, verify_media=True)
                    auth = t.rtsp_authenticate(LOOPBACK, cam.port, "/live", 2.0, GOOD)
                    if auth.stage is Stage.OK:
                        reprs.append(repr(auth.handle))  # while the credential is still held
                        t.verify_stream(auth.handle, 0.6)
                        reprs.append(repr(auth.handle))
        blob = "\n".join(logs.output) + out.getvalue() + err.getvalue() + "\n".join(reprs)
        import base64
        self.assertNotIn(FAKE_PASSWORD, blob)
        self.assertNotIn(base64.b64encode(f"{FAKE_USER}:{FAKE_PASSWORD}".encode()).decode(), blob)
        self.assertNotIn("Basic ", blob)


class MediaRedirect(LoopbackRedirect):
    """Test-only: see LoopbackRedirect. Forwards ``probe_only`` so the manager treats it like the real transport."""


class MediaManagerTests(unittest.TestCase):
    TS = "2026-12-18T08:00:00+00:00"
    NETS = (ipaddress.ip_network("192.168.10.0/24"),)

    def build(self, port, *, max_attempts=3, connect_timeout=1.0, password=FAKE_PASSWORD, registry=None):
        registry = registry or CameraRegistry(self.NETS, clock=lambda: self.TS)
        if len(registry) == 0:
            registry.add({"camera_id": "lobby-01", "display_name": "Lobby", "ip": "192.168.10.21", "port": 554, "stream_path": "/live",
                          "manufacturer": "Fake", "model": "F-1", "credential_ref": "lobby-01-admin", "enabled": True})
        policy = CameraPolicyConfig(allowed_networks=self.NETS, connect_timeout_seconds=connect_timeout, max_attempts=max_attempts,
                                    backoff_base_seconds=0.5, backoff_max_seconds=8.0, operation_timeout_seconds=30.0,
                                    transport="rtsp", rtsp_allow_basic_auth=True, rtsp_verify_media=True)
        creds = MockCredentialProvider({"lobby-01-admin": (FAKE_USER, password)})
        waits = []
        transport = MediaRedirect(RtspTransport(allow_basic_auth=True, verify_media=True), port)
        mgr = CameraConnectionManager(registry, policy, creds, transport, wait=lambda s, c: waits.append(s) or False)
        self.addCleanup(mgr.shutdown)
        return mgr, waits, registry

    def test_operational_only_after_a_valid_frame(self):
        with FakeRtspCamera(fake.REACHABLE) as cam:
            mgr, _, _ = self.build(cam.port)
            r = mgr.connect("lobby-01")
        self.assertEqual((r.status, r.state), (ConnectionStatus.OPERATIONAL, SessionState.OPERATIONAL))
        self.assertGreater(cam.frames_sent, 0)
        self.assertEqual(cam.teardowns, 1)

    def test_operational_with_authentication(self):
        with FakeRtspCamera(fake.AUTH_SUCCESS) as cam:
            mgr, _, _ = self.build(cam.port)
            self.assertEqual(mgr.connect("lobby-01").status, ConnectionStatus.OPERATIONAL)
        self.assertEqual([r.method for r in cam.credentialed()], ["DESCRIBE", "SETUP", "PLAY", "TEARDOWN"])

    def test_sdp_only_results_stay_rtsp_capable(self):
        for scenario in (fake.SDP_UNSUPPORTED_CODEC, fake.SETUP_UNSUPPORTED, fake.SETUP_AUTH_REQUIRED):
            with self.subTest(scenario), FakeRtspCamera(scenario) as cam:
                mgr, waits, _ = self.build(cam.port)
                r = mgr.connect("lobby-01")
                self.assertEqual((r.status, r.state), (ConnectionStatus.RTSP_CAPABLE, SessionState.RTSP_CAPABLE))
                self.assertEqual(waits, [])

    def test_authentication_failures_are_never_retried(self):
        for scenario in (fake.AUTH_FAILURE, fake.AUTH_SETUP_REJECTED):
            with self.subTest(scenario), FakeRtspCamera(scenario) as cam:
                mgr, waits, _ = self.build(cam.port)
                r = mgr.connect("lobby-01")
                self.assertEqual(r.status, ConnectionStatus.AUTH_FAILED)
                self.assertEqual(r.attempts, 1)
                self.assertEqual(waits, [], "no backoff, no retry")
                self.assertLessEqual(len(cam.credentialed()), 2)
                self.assertEqual(len([r for r in cam.credentialed() if r.method == "SETUP"]), 1 if scenario == fake.AUTH_SETUP_REJECTED else 0)

    def test_wrong_password_fails_once(self):
        with FakeRtspCamera(fake.AUTH_SUCCESS) as cam:
            mgr, waits, _ = self.build(cam.port, password="not-the-fake-password")
            r = mgr.connect("lobby-01")
        self.assertEqual(r.status, ConnectionStatus.AUTH_FAILED)
        self.assertEqual((len(cam.credentialed()), waits), (1, []))

    def test_timeout_and_malformed_rtp_are_not_operational_and_not_retried(self):
        for scenario in (fake.MEDIA_NO_FRAMES, fake.MEDIA_BAD_RTP, fake.MEDIA_BAD_NAL, fake.MEDIA_SEQ_GAP, fake.MEDIA_WRONG_PT, fake.MEDIA_DISCONNECT):
            with self.subTest(scenario), FakeRtspCamera(scenario) as cam:
                mgr, waits, _ = self.build(cam.port, connect_timeout=0.8)
                r = mgr.connect("lobby-01")
                self.assertEqual(r.status, ConnectionStatus.STREAM_UNAVAILABLE)
                self.assertNotEqual(r.state, SessionState.OPERATIONAL)
                self.assertEqual((r.attempts, waits), (1, []))

    def test_disconnect_then_reconnect(self):
        with FakeRtspCamera(fake.MEDIA_DISCONNECT) as cam:
            mgr, waits, _ = self.build(cam.port, connect_timeout=1.0)
            first = mgr.connect("lobby-01")
            self.assertEqual(first.status, ConnectionStatus.STREAM_UNAVAILABLE)
            cam.scenario = fake.REACHABLE  # the camera recovers
            second = mgr.connect("lobby-01")
            self.assertEqual(second.status, ConnectionStatus.OPERATIONAL)
            cam.scenario = fake.MEDIA_DISCONNECT  # and drops again
            third = mgr.connect("lobby-01")
            self.assertNotEqual(third.status, ConnectionStatus.ALREADY_ACTIVE, "an operational camera must be probed again")
            self.assertEqual(third.status, ConnectionStatus.STREAM_UNAVAILABLE)
            cam.scenario = fake.REACHABLE
            self.assertEqual(mgr.connect("lobby-01").status, ConnectionStatus.OPERATIONAL)
        self.assertEqual(waits, [])

    def test_operational_camera_is_reprobed_and_noticed_when_it_goes_away(self):
        cam = FakeRtspCamera(fake.REACHABLE).start()
        mgr, waits, _ = self.build(cam.port, max_attempts=1, connect_timeout=REFUSAL_TIMEOUT)
        self.assertEqual(mgr.connect("lobby-01").status, ConnectionStatus.OPERATIONAL)
        self.assertEqual(mgr.connect("lobby-01").status, ConnectionStatus.OPERATIONAL)  # reprobe, not ALREADY_ACTIVE
        cam.stop()
        gone = mgr.connect("lobby-01")
        self.assertIn(gone.status, (ConnectionStatus.UNREACHABLE, ConnectionStatus.TIMEOUT))
        self.assertEqual(waits, [])

    def test_shutdown_after_operational_leaves_nothing_open(self):
        with FakeRtspCamera(fake.REACHABLE) as cam:
            mgr, _, _ = self.build(cam.port)
            mgr.connect("lobby-01")
            mgr.shutdown()
            self.assertEqual(mgr.state("lobby-01"), SessionState.CLOSED)


class MediaHealthTests(HealthTestBase):
    """The real manager and fake camera driving the real health monitor."""

    def manager_for(self, cam):
        nets = (ipaddress.ip_network("192.168.10.0/24"),)
        policy = CameraPolicyConfig(allowed_networks=nets, connect_timeout_seconds=1.0, max_attempts=1, operation_timeout_seconds=30.0,
                                    transport="rtsp", rtsp_allow_basic_auth=True, rtsp_verify_media=True)
        creds = MockCredentialProvider({"lobby-01-admin": (FAKE_USER, FAKE_PASSWORD)})
        transport = MediaRedirect(RtspTransport(allow_basic_auth=True, verify_media=True), cam.port)
        mgr = CameraConnectionManager(self.registry, policy, creds, transport, wait=lambda s, c: False)
        self.addCleanup(mgr.shutdown)
        return mgr

    def test_health_follows_the_probe_through_failure_recovery_and_loss(self):
        with FakeRtspCamera(fake.SDP_UNSUPPORTED_CODEC) as cam:
            m = self.monitor(self.manager_for(cam))
            # 1. SDP only: degraded and unverified, never online
            self.assertEqual(m.poll_once()["lobby-01"], HealthState.DEGRADED)
            snap = m.snapshot("lobby-01")
            self.assertEqual(snap["failure_class"], FailureClass.UNVERIFIED.value)
            self.assertIsNone(snap["last_stream_verified_utc"])
            # 2. a valid frame arrives: online, stream verified recorded
            cam.scenario = fake.REACHABLE
            self.assertEqual(m.poll_once()["lobby-01"], HealthState.ONLINE)
            snap = m.snapshot("lobby-01")
            self.assertEqual(snap["failure_class"], FailureClass.NONE.value)
            self.assertIsNotNone(snap["last_stream_verified_utc"])
            self.assertEqual(self.registry.get("lobby-01").health, "online")
            # 3. the next poll really probes again and the camera stays online
            self.assertEqual(m.poll_once()["lobby-01"], HealthState.ONLINE)
            # 4. the stream breaks: degraded with a stream failure, no longer online
            self.mono.now += 120  # past the event cooldown, so the repeated "stream" category is recorded again
            cam.scenario = fake.MEDIA_BAD_RTP
            self.assertEqual(m.poll_once()["lobby-01"], HealthState.DEGRADED)
            self.assertEqual(m.snapshot("lobby-01")["failure_class"], FailureClass.STREAM.value)
            # 5. recovery
            cam.scenario = fake.REACHABLE
            self.assertEqual(m.poll_once()["lobby-01"], HealthState.ONLINE)
        details = [e.get("evidence", {}).get("detail", "") for e in map(lambda e: e if isinstance(e, dict) else e.__dict__, self.events())]
        self.assertTrue(any("rtsp capable" in d for d in details), details)
        self.assertTrue(any("stream unavailable" in d for d in details), details)

    def test_credentials_rejected_after_verified_operation_is_flagged_not_confirmed(self):
        with FakeRtspCamera(fake.AUTH_SUCCESS) as cam:
            m = self.monitor(self.manager_for(cam))
            self.assertEqual(m.poll_once()["lobby-01"], HealthState.ONLINE)
            cam.scenario = fake.AUTH_FAILURE
            self.assertEqual(m.poll_once()["lobby-01"], HealthState.DEGRADED)
            self.assertEqual(m.snapshot("lobby-01")["failure_class"], FailureClass.AUTHENTICATION.value)
        self.assertTrue(any("suspected" in str(e).lower() for e in self.events()))


if __name__ == "__main__":
    unittest.main()
