import ast
import base64
import io
import ipaddress
import logging
import re
import unittest
from pathlib import Path
from contextlib import redirect_stderr, redirect_stdout

from securevision.cameras import CameraRegistry
from securevision.config import CameraPolicyConfig
from securevision.connection import CameraConnectionManager, ConnectionStatus, SessionState, Stage
from securevision.credentials import Credential, MockCredentialProvider
from securevision.rtsp import (
    MAX_BODY_BYTES,
    RtspProbeHandle,
    RtspProtocolError,
    RtspResponse,
    RtspTransport,
    basic_authorization,
    build_request,
    build_url,
    challenge_schemes,
    check_cseq,
    content_length,
    offers_method,
    parse_response_head,
    sdp_has_video,
)
from tests import fake_rtsp_camera as fake
from tests.fake_rtsp_camera import FAKE_PASSWORD, FAKE_USER, FakeRtspCamera, closed_port

LOOPBACK = ipaddress.ip_address("127.0.0.1")
# Windows needs about 2 s to report a refused connection to a closed loopback port (SYN retransmit), so any test
# that expects UNREACHABLE must allow longer than that or it observes a TIMEOUT instead.
REFUSAL_TIMEOUT = 5.0
GOOD = Credential(FAKE_USER, FAKE_PASSWORD)
BAD = Credential(FAKE_USER, "wrong-fake-password")


def head(*lines):
    return ("\r\n".join(lines)).encode("ascii")


class ParserTests(unittest.TestCase):
    def test_valid_response(self):
        r = parse_response_head(head("RTSP/1.0 200 OK", "CSeq: 1", "Public: OPTIONS, DESCRIBE"))
        self.assertEqual((r.status, r.reason), (200, "OK"))
        self.assertTrue(offers_method(r, "describe"))
        self.assertFalse(offers_method(r, "PLAY"))
        check_cseq(r, 1)

    def test_malformed_heads_rejected(self):
        bad = [
            b"", b"garbage", b"HTTP/1.1 200 OK\r\nCSeq: 1", b"RTSP/2.0 200 OK", b"RTSP/1.0 20 OK", b"RTSP/1.0 999 X",
            b"RTSP/1.0 200 OK\r\nno colon here", b"RTSP/1.0 200 OK\r\n folded: header", b"RTSP/1.0 200 OK\nCSeq: 1",
            b"RTSP/1.0 200 OK\r\nBad Name: x", "RTSP/1.0 200 OK\r\nX: caf\u00e9".encode("utf-8"), b"RTSP/1.0 200 OK\r\nX: a\x00b",
            b"RTSP/1.0 200 OK\r\n" + b"X: " + b"a" * 5000, b"A" * 9000,
        ]
        for data in bad:
            with self.assertRaises(RtspProtocolError, msg=data[:40]):
                parse_response_head(data)

    def test_too_many_headers_rejected(self):
        lines = ["RTSP/1.0 200 OK"] + [f"X-{i}: v" for i in range(70)]
        with self.assertRaises(RtspProtocolError):
            parse_response_head(head(*lines))

    def test_cseq_must_echo_request(self):
        for lines in (("RTSP/1.0 200 OK",), ("RTSP/1.0 200 OK", "CSeq: 2"), ("RTSP/1.0 200 OK", "CSeq: 1", "CSeq: 1"), ("RTSP/1.0 200 OK", "CSeq: x")):
            with self.assertRaises(RtspProtocolError):
                check_cseq(parse_response_head(head(*lines)), 1)

    def test_content_length_rules(self):
        self.assertEqual(content_length(parse_response_head(head("RTSP/1.0 200 OK", "Content-Length: 12"))), 12)
        self.assertEqual(content_length(parse_response_head(head("RTSP/1.0 200 OK"))), 0)
        for value in ("-1", "1e3", "abc", "", str(MAX_BODY_BYTES + 1), "9999999"):
            with self.assertRaises(RtspProtocolError, msg=value):
                content_length(parse_response_head(head("RTSP/1.0 200 OK", f"Content-Length: {value}")))
        with self.assertRaises(RtspProtocolError):  # conflicting duplicates
            content_length(parse_response_head(head("RTSP/1.0 200 OK", "Content-Length: 1", "Content-Length: 2")))

    def test_challenge_schemes(self):
        r = parse_response_head(head("RTSP/1.0 401 Unauthorized", "CSeq: 1", 'WWW-Authenticate: Digest realm="x"', 'WWW-Authenticate: BASIC realm="x"'))
        self.assertEqual(challenge_schemes(r), {"digest", "basic"})

    def test_sdp_detection(self):
        def resp(body, ctype="application/sdp"):
            headers = {"content-type": [ctype]} if ctype else {}
            return RtspResponse(200, "OK", headers, body.encode())

        self.assertTrue(sdp_has_video(resp(fake.SDP)))
        self.assertTrue(sdp_has_video(resp(fake.SDP, "application/sdp; charset=utf-8")))
        self.assertFalse(sdp_has_video(resp(fake.SDP_NO_VIDEO)))
        self.assertFalse(sdp_has_video(resp(fake.SDP, "text/html")))
        self.assertFalse(sdp_has_video(resp(fake.SDP, None)))
        self.assertFalse(sdp_has_video(resp("m=video 0 RTP/AVP 96\r\n")))  # must begin with v=0
        self.assertFalse(sdp_has_video(RtspResponse(200, "OK", {"content-type": ["application/sdp"]}, b"\xff\xfe")))

    def test_url_building(self):
        self.assertEqual(build_url(ipaddress.ip_address("192.168.10.21"), 554, "/live"), "rtsp://192.168.10.21:554/live")
        self.assertEqual(build_url(ipaddress.ip_address("fd00::5"), 8554, "/a/b"), "rtsp://[fd00::5]:8554/a/b")
        for port, path in ((0, "/x"), (70000, "/x"), (True, "/x"), (554, "x"), (554, "/a b"), (554, "/a\r\nX: y")):
            with self.assertRaises(ValueError, msg=(port, path)):
                build_url(LOOPBACK, port, path)

    def test_url_never_contains_credentials(self):
        self.assertNotIn("@", build_url(LOOPBACK, 554, "/live"))

    def test_request_framing_and_header_injection(self):
        req = build_request("DESCRIBE", "rtsp://127.0.0.1:554/live", 3, {"Accept": "application/sdp"})
        self.assertTrue(req.startswith(b"DESCRIBE rtsp://127.0.0.1:554/live RTSP/1.0\r\nCSeq: 3\r\n"))
        self.assertTrue(req.endswith(b"\r\n\r\n"))
        with self.assertRaises(ValueError):
            build_request("DESCRIBE", "rtsp://x/", 1, {"X": "a\r\nInjected: 1"})

    def test_basic_authorization(self):
        value = basic_authorization(GOOD)
        self.assertEqual(base64.b64decode(value.split(" ", 1)[1]).decode(), f"{FAKE_USER}:{FAKE_PASSWORD}")
        for cred in (Credential("", "p"), Credential("a:b", "p"), Credential("u\r\n", "p"), Credential("u", "p\r\nX: 1"), Credential("u", "p\x00")):
            with self.assertRaises(ValueError):
                basic_authorization(cred)


class TransportScenarioTests(unittest.TestCase):
    """The adapter against the fake camera (loopback only), one scenario at a time."""

    def probe(self, scenario, credential=GOOD, allow_basic=True, timeout=2.0):
        with FakeRtspCamera(scenario) as cam:
            transport = RtspTransport(allow_basic_auth=allow_basic)
            outcome = transport.rtsp_authenticate(LOOPBACK, cam.port, "/live", timeout, credential)
            return outcome, cam, transport

    # --- the six required scenarios ---------------------------------------------------------------------------
    def test_1_reachable_camera(self):
        with FakeRtspCamera(fake.REACHABLE) as cam:
            t = RtspTransport()
            self.assertEqual(t.tcp_check(LOOPBACK, cam.port, 2.0).stage, Stage.OK)
            outcome = t.rtsp_authenticate(LOOPBACK, cam.port, "/live", 2.0, GOOD)
            self.assertEqual(outcome.stage, Stage.OK)
            self.assertFalse(outcome.handle.authenticated)  # nothing was asked for
            self.assertEqual(t.verify_stream(outcome.handle, 1.0).stage, Stage.RTSP_CAPABLE)
            self.assertEqual([r.method for r in cam.seen()], ["OPTIONS", "DESCRIBE"])
            self.assertEqual(cam.credentialed(), [], "credentials must not be sent when none were requested")

    def test_2_unavailable_camera(self):
        port = closed_port()
        t = RtspTransport()
        self.assertEqual(t.tcp_check(LOOPBACK, port, REFUSAL_TIMEOUT).stage, Stage.UNREACHABLE)
        self.assertEqual(t.rtsp_authenticate(LOOPBACK, port, "/live", REFUSAL_TIMEOUT, GOOD).stage, Stage.UNREACHABLE)

    def test_3_timeout(self):
        outcome, cam, _ = self.probe(fake.TIMEOUT, timeout=0.6)
        self.assertEqual(outcome.stage, Stage.TIMEOUT)
        self.assertEqual(cam.credentialed(), [])

    def test_4_malformed_response(self):
        outcome, _, _ = self.probe(fake.MALFORMED)
        self.assertEqual(outcome.stage, Stage.ERROR)

    def test_5_authentication_failure(self):
        outcome, cam, _ = self.probe(fake.AUTH_FAILURE)
        self.assertEqual(outcome.stage, Stage.AUTH_FAILED)
        self.assertEqual(len(cam.credentialed()), 1, "an authentication failure must never be retried")
        self.assertEqual(cam.connections, 1)

    def test_5b_wrong_credentials_against_accepting_camera(self):
        outcome, cam, _ = self.probe(fake.AUTH_SUCCESS, credential=BAD)
        self.assertEqual(outcome.stage, Stage.AUTH_FAILED)
        self.assertEqual(len(cam.credentialed()), 1)
        self.assertFalse(cam.credentialed()[0].authorization_ok)

    def test_6_successful_authentication(self):
        outcome, cam, t = self.probe(fake.AUTH_SUCCESS)
        self.assertEqual(outcome.stage, Stage.OK)
        self.assertTrue(outcome.handle.authenticated)
        self.assertEqual(t.verify_stream(outcome.handle, 1.0).stage, Stage.RTSP_CAPABLE)
        sent = cam.credentialed()
        self.assertEqual(len(sent), 1)
        self.assertTrue(sent[0].authorization_ok)
        self.assertEqual([r.method for r in cam.seen()], ["OPTIONS", "DESCRIBE", "DESCRIBE"])
        self.assertFalse(cam.seen("OPTIONS")[0].has_authorization)
        self.assertFalse(cam.seen("DESCRIBE")[0].has_authorization, "credentials only after a challenge")

    # --- hostile or odd peers ---------------------------------------------------------------------------------
    def test_basic_is_off_by_default_and_sends_nothing(self):
        outcome, cam, _ = self.probe(fake.AUTH_SUCCESS, allow_basic=False)
        self.assertEqual(outcome.stage, Stage.UNSUPPORTED)
        self.assertEqual(cam.credentialed(), [])

    def test_digest_challenge_is_unsupported_and_sends_nothing(self):
        outcome, cam, _ = self.probe(fake.DIGEST_ONLY, allow_basic=True)
        self.assertEqual(outcome.stage, Stage.UNSUPPORTED)
        self.assertEqual(cam.credentialed(), [])

    def test_wrong_cseq_oversized_head_and_dropped_connection(self):
        for scenario in (fake.WRONG_CSEQ, fake.OVERSIZED_HEAD, fake.DROP, fake.NO_DESCRIBE, fake.SERVER_ERROR):
            outcome, _, _ = self.probe(scenario)
            self.assertEqual(outcome.stage, Stage.ERROR, scenario)

    def test_path_not_found_and_no_video(self):
        self.assertEqual(self.probe(fake.NOT_FOUND)[0].stage, Stage.STREAM_UNAVAILABLE)
        outcome, _, t = self.probe(fake.NO_VIDEO)
        self.assertEqual(outcome.stage, Stage.OK)
        self.assertEqual(t.verify_stream(outcome.handle, 1.0).stage, Stage.STREAM_UNAVAILABLE)

    def test_verify_and_close_with_foreign_handles(self):
        t = RtspTransport()
        self.assertEqual(t.verify_stream(object(), 1.0).stage, Stage.ERROR)
        self.assertEqual(t.verify_stream(None, 1.0).stage, Stage.ERROR)
        handle = RtspProbeHandle(has_video=True, authenticated=False)
        t.close(handle)
        t.close(handle)  # idempotent
        t.close(object())
        self.assertEqual(t.verify_stream(handle, 1.0).stage, Stage.ERROR)

    def test_unusable_credential_is_error_not_a_retry(self):
        outcome, cam, _ = self.probe(fake.AUTH_SUCCESS, credential=Credential("a:b", "x"))
        self.assertEqual(outcome.stage, Stage.ERROR)
        self.assertEqual(cam.credentialed(), [])

    def test_fake_server_refuses_non_loopback(self):
        for host in ("0.0.0.0", "192.168.10.21", "", "localhost"):
            with self.assertRaises(ValueError):
                FakeRtspCamera(fake.REACHABLE, host=host)

    def test_fake_server_is_bound_to_loopback(self):
        with FakeRtspCamera(fake.REACHABLE) as cam:
            self.assertEqual(cam._server.server_address[0], "127.0.0.1")


class NoSecretLeakTests(unittest.TestCase):
    def test_password_never_in_logs_output_or_reprs(self):
        out, err = io.StringIO(), io.StringIO()
        # Capture on the package logger itself: other tests configure it with propagate=False, so the root logger
        # would see nothing when the whole suite runs.
        previous_disable = logging.root.manager.disable
        logging.disable(logging.NOTSET)
        self.addCleanup(logging.disable, previous_disable)
        with self.assertLogs("securevision", level="DEBUG") as logs, redirect_stdout(out), redirect_stderr(err):
            logging.getLogger("securevision.rtsp").warning("sentinel so assertLogs has a record")
            for scenario in (fake.AUTH_SUCCESS, fake.AUTH_FAILURE, fake.MALFORMED, fake.DIGEST_ONLY, fake.REACHABLE):
                with FakeRtspCamera(scenario) as cam:
                    t = RtspTransport(allow_basic_auth=True)
                    t.rtsp_authenticate(LOOPBACK, cam.port, "/live", 1.0, GOOD)
        blob = "\n".join(logs.output) + out.getvalue() + err.getvalue() + repr(GOOD) + str(GOOD)
        self.assertNotIn(FAKE_PASSWORD, blob)
        self.assertNotIn(base64.b64encode(f"{FAKE_USER}:{FAKE_PASSWORD}".encode()).decode(), blob)

    def test_exception_text_is_not_peer_data(self):
        try:
            parse_response_head(b"RTSP/1.0 200 OK\r\nX: " + b"SECRET-PEER-TEXT\x00")
        except RtspProtocolError as exc:
            self.assertNotIn("SECRET-PEER-TEXT", str(exc))


class LoopbackRedirect:
    """TEST-ONLY wrapper. The manager refuses loopback destinations (correctly), so the registered camera
    sits at a private address and this wrapper redirects the connection to the fake camera on 127.0.0.1.
    It exists only here; nothing in the shipped code can redirect a destination."""

    def __init__(self, inner, port):
        self.inner, self.port = inner, port

    @property
    def probe_only(self):
        return getattr(self.inner, "probe_only", False)

    def tcp_check(self, address, port, timeout_seconds):
        return self.inner.tcp_check(LOOPBACK, self.port, timeout_seconds)

    def rtsp_authenticate(self, address, port, stream_path, timeout_seconds, credential):
        return self.inner.rtsp_authenticate(LOOPBACK, self.port, stream_path, timeout_seconds, credential)

    def verify_stream(self, handle, timeout_seconds):
        return self.inner.verify_stream(handle, timeout_seconds)

    def close(self, handle):
        self.inner.close(handle)


class ManagerIntegrationTests(unittest.TestCase):
    TS = "2026-12-18T08:00:00+00:00"

    def manager(self, port, *, allow_basic=True, password=FAKE_PASSWORD, max_attempts=3, connect_timeout=0.6):
        nets = (ipaddress.ip_network("192.168.10.0/24"),)
        registry = CameraRegistry(nets, clock=lambda: self.TS)
        registry.add({
            "camera_id": "lobby-01", "display_name": "Lobby", "ip": "192.168.10.21", "port": 554, "stream_path": "/live",
            "manufacturer": "Fake", "model": "F-1", "credential_ref": "lobby-01-admin", "enabled": True,
        })
        policy = CameraPolicyConfig(allowed_networks=nets, connect_timeout_seconds=connect_timeout, max_attempts=max_attempts,
                                    backoff_base_seconds=0.5, backoff_max_seconds=8.0, operation_timeout_seconds=20.0,
                                    transport="rtsp", rtsp_allow_basic_auth=allow_basic)
        creds = MockCredentialProvider({"lobby-01-admin": (FAKE_USER, password)})
        waits = []
        transport = LoopbackRedirect(RtspTransport(allow_basic_auth=allow_basic), port)
        mgr = CameraConnectionManager(registry, policy, creds, transport, wait=lambda s, c: waits.append(s) or False)
        self.addCleanup(mgr.shutdown)
        return mgr, waits

    def test_reachable_camera_is_rtsp_capable_not_operational(self):
        with FakeRtspCamera(fake.REACHABLE) as cam:
            mgr, _ = self.manager(cam.port)
            r = mgr.connect("lobby-01")
        self.assertEqual((r.status, r.state), (ConnectionStatus.RTSP_CAPABLE, SessionState.RTSP_CAPABLE))
        self.assertEqual(r.status.value, "rtsp_capable")
        self.assertEqual(cam.credentialed(), [])

    def test_successful_authentication_is_rtsp_capable_not_operational(self):
        with FakeRtspCamera(fake.AUTH_SUCCESS) as cam:
            mgr, _ = self.manager(cam.port)
            r = mgr.connect("lobby-01")
        self.assertEqual(r.status, ConnectionStatus.RTSP_CAPABLE)
        self.assertEqual(len(cam.credentialed()), 1)

    def test_no_scenario_can_ever_be_operational(self):
        scenarios = (fake.REACHABLE, fake.AUTH_SUCCESS, fake.AUTH_FAILURE, fake.DIGEST_ONLY, fake.MALFORMED, fake.NO_VIDEO,
                     fake.NOT_FOUND, fake.WRONG_CSEQ, fake.DROP, fake.NO_DESCRIBE, fake.SERVER_ERROR)
        for scenario in scenarios:
            with self.subTest(scenario), FakeRtspCamera(scenario) as cam:
                mgr, _ = self.manager(cam.port)
                r = mgr.connect("lobby-01")
                self.assertNotEqual(r.status, ConnectionStatus.OPERATIONAL)
                self.assertNotEqual(r.state, SessionState.OPERATIONAL)

    def test_rtsp_capable_is_not_an_active_session_so_the_camera_is_probed_again(self):
        with FakeRtspCamera(fake.REACHABLE) as cam:
            mgr, _ = self.manager(cam.port)
            first = mgr.connect("lobby-01")
            second = mgr.connect("lobby-01")
        self.assertEqual(first.status, ConnectionStatus.RTSP_CAPABLE)
        self.assertEqual(second.status, ConnectionStatus.RTSP_CAPABLE)  # not ALREADY_ACTIVE
        self.assertEqual(cam.connections, 4)  # TCP check + probe, twice

    def test_authentication_failure_is_final(self):
        with FakeRtspCamera(fake.AUTH_FAILURE) as cam:
            mgr, waits = self.manager(cam.port)
            r = mgr.connect("lobby-01")
        self.assertEqual(r.status, ConnectionStatus.AUTH_FAILED)
        self.assertEqual(r.attempts, 1)
        self.assertEqual(len(cam.credentialed()), 1, "credentials must be presented exactly once")
        self.assertEqual(waits, [], "no backoff or retry after an authentication failure")

    def test_wrong_password_is_auth_failed(self):
        with FakeRtspCamera(fake.AUTH_SUCCESS) as cam:
            mgr, _ = self.manager(cam.port, password="not-the-fake-password")
            r = mgr.connect("lobby-01")
        self.assertEqual(r.status, ConnectionStatus.AUTH_FAILED)
        self.assertEqual(len(cam.credentialed()), 1)

    def test_unavailable_camera_retries_are_bounded(self):
        mgr, waits = self.manager(closed_port(), max_attempts=2, connect_timeout=REFUSAL_TIMEOUT)
        r = mgr.connect("lobby-01")
        self.assertEqual(r.status, ConnectionStatus.UNREACHABLE)
        self.assertEqual(r.attempts, 2, "retries are bounded by max_attempts")
        self.assertEqual(waits, [0.5])

    def test_timeout_is_not_retried_and_sends_no_credentials(self):
        with FakeRtspCamera(fake.TIMEOUT) as cam:
            mgr, waits = self.manager(cam.port)
            r = mgr.connect("lobby-01")
        self.assertEqual(r.status, ConnectionStatus.TIMEOUT)
        self.assertEqual(waits, [])
        self.assertEqual(cam.credentialed(), [])

    def test_malformed_response_is_error_without_retry(self):
        with FakeRtspCamera(fake.MALFORMED) as cam:
            mgr, waits = self.manager(cam.port)
            r = mgr.connect("lobby-01")
        self.assertEqual(r.status, ConnectionStatus.ERROR)
        self.assertEqual(waits, [])

    def test_digest_or_disabled_basic_is_tcp_reachable_only(self):
        with FakeRtspCamera(fake.DIGEST_ONLY) as cam:
            mgr, _ = self.manager(cam.port)
            self.assertEqual(mgr.connect("lobby-01").status, ConnectionStatus.TCP_REACHABLE_ONLY)
        self.assertEqual(cam.credentialed(), [])
        with FakeRtspCamera(fake.AUTH_SUCCESS) as cam:
            mgr, _ = self.manager(cam.port, allow_basic=False)
            self.assertEqual(mgr.connect("lobby-01").status, ConnectionStatus.TCP_REACHABLE_ONLY)
        self.assertEqual(cam.credentialed(), [])

    def test_no_video_track_is_stream_unavailable(self):
        with FakeRtspCamera(fake.NO_VIDEO) as cam:
            mgr, _ = self.manager(cam.port)
            r = mgr.connect("lobby-01")
        self.assertEqual(r.status, ConnectionStatus.STREAM_UNAVAILABLE)
        self.assertNotEqual(r.state, SessionState.OPERATIONAL)

    def test_manager_still_refuses_loopback_registry_entries(self):
        # The destination policy is unchanged: a camera registered at 127.0.0.1 can never be added.
        nets = (ipaddress.ip_network("192.168.10.0/24"),)
        registry = CameraRegistry(nets, clock=lambda: self.TS)
        with self.assertRaises(Exception):
            registry.add({"camera_id": "bad", "display_name": "x", "ip": "127.0.0.1", "port": 554, "stream_path": "/live",
                          "manufacturer": "F", "model": "F", "credential_ref": "bad-ref", "enabled": True})


class StaticGuardTests(unittest.TestCase):
    """Source-level guarantees for the adapter module."""

    SRC = (Path(__file__).resolve().parent.parent / "src" / "securevision" / "rtsp.py").read_text(encoding="utf-8")

    def imported_modules(self):
        tree = ast.parse(self.SRC)
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names.add(node.module.split(".")[0])
        return names

    def test_no_http_tls_dns_or_hash_modules(self):
        forbidden = {"urllib", "http", "ssl", "requests", "hashlib", "hmac", "subprocess", "ftplib", "smtplib", "asyncio"}
        self.assertEqual(self.imported_modules() & forbidden, set())

    def test_no_digest_no_udp_and_only_the_approved_methods(self):
        code = "\n".join(line for line in self.SRC.splitlines() if not line.lstrip().startswith(("#", '"', "*")))
        for needle in ("md5", "nonce=", "response=", "SOCK_DGRAM", "AF_PACKET", "SOCK_RAW", "RECORD", "ANNOUNCE", "SET_PARAMETER"):
            self.assertNotIn(needle, code, needle)
        tree = ast.parse(self.SRC)
        methods = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "request" and node.args:
                first = node.args[0]
                if isinstance(first, ast.Constant) and isinstance(first.value, str):
                    methods.add(first.value)
        self.assertEqual(methods, {"OPTIONS", "DESCRIBE", "SETUP", "PLAY", "TEARDOWN"})

    def test_stage_ok_is_only_returned_after_a_verified_frame(self):
        tree = ast.parse(self.SRC)
        verify = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "verify_stream")
        self.assertNotIn("Stage.OK", ast.get_source_segment(self.SRC, verify))  # SDP-only paths are RTSP_CAPABLE
        media = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "_verify_media_stream")
        source = ast.get_source_segment(self.SRC, media)
        self.assertEqual(source.count("Stage.OK"), 1)
        self.assertLess(source.index("verifier.feed("), source.index("Stage.OK"))

    def test_no_hostnames_or_dns_lookups(self):
        self.assertNotIn("getaddrinfo", self.SRC)
        self.assertNotIn("gethostbyname", self.SRC)
        self.assertIsNone(re.search(r"https?://", self.SRC.replace("HTTP-style", "")))

    def test_fake_camera_only_binds_loopback(self):
        text = (Path(__file__).resolve().parent / "fake_rtsp_camera.py").read_text(encoding="utf-8")
        self.assertNotIn("0.0.0.0", text.replace('"0.0.0.0"', ""))
        self.assertIn('("127.0.0.1", 0)', text)


if __name__ == "__main__":
    unittest.main()
