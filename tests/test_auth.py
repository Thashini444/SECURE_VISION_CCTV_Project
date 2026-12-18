import http.client
import logging
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from securevision.api import ApiServer
from securevision.auth import ALLOWED_SCOPES, AuthError, TokenService
from securevision.config import AuthConfig
from securevision.db import Database
from securevision.eventdb import SqliteEventStore
from securevision.events import Category, Classification, Source

START = datetime(2026, 12, 18, 8, 0, 0, tzinfo=timezone.utc)


class Clock:
    def __init__(self):
        self.now = START
        self.mono = 1000.0

    def utc(self):
        return self.now

    def monotonic(self):
        return self.mono

    def advance(self, seconds):
        self.now += timedelta(seconds=seconds)
        self.mono += seconds


class AuthBase(unittest.TestCase):
    policy = AuthConfig(token_lifetime_days=30, max_failures=3, failure_window_seconds=60.0, cooldown_seconds=120.0)

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = Path(self._tmp.name) / "sv.db"
        self.db = Database(self.path, create=True)
        self.addCleanup(self.db.close)
        self.events = SqliteEventStore(self.db, "chain")
        self.clock = Clock()
        self.svc = TokenService(self.db, self.policy, self.events.append, self.clock.utc, self.clock.monotonic)

    def wrong(self, created):
        return created.token[:-1] + ("A" if created.token[-1] != "A" else "B")


class TokenLifecycleTests(AuthBase):
    def test_create_and_authenticate(self):
        created = self.svc.create("operator-console", ["cameras:read", "events:read"])
        principal = self.svc.authenticate(created.token)
        self.assertEqual(principal.name, "operator-console")
        self.assertEqual(principal.scopes, frozenset({"cameras:read", "events:read"}))

    def test_default_scopes_are_all_read_only(self):
        created = self.svc.create("viewer")
        self.assertEqual(set(created.scopes), ALLOWED_SCOPES)
        self.assertTrue(all(s.endswith(":read") for s in created.scopes))

    def test_raw_token_never_stored(self):
        created = self.svc.create("viewer")
        self.db.close()
        data = self.path.read_bytes() + b"".join(p.read_bytes() for p in self.path.parent.glob("sv.db-*"))
        secret_part = created.token.split("_", 2)[2]
        self.assertNotIn(secret_part.encode(), data)
        self.assertNotIn(created.token.encode(), data)
        db2 = Database(self.path)
        self.addCleanup(db2.close)
        row = db2.query("SELECT token_hash FROM auth_tokens")[0][0]
        self.assertEqual(len(row), 64)

    def test_token_not_in_repr_lifecycle_or_events(self):
        created = self.svc.create("viewer")
        self.assertNotIn(created.token, repr(created))
        self.svc.authenticate(self.wrong(created))
        blob = repr(self.db.query("SELECT * FROM lifecycle_records")) + repr(self.db.query("SELECT * FROM events"))
        self.assertNotIn(created.token.split("_", 2)[2], blob)

    def test_token_not_in_logs(self):
        with self.assertNoLogs("securevision", level="DEBUG"):
            created = self.svc.create("viewer")
            self.svc.authenticate(created.token)
            self.svc.authenticate(self.wrong(created))

    def test_expiry(self):
        created = self.svc.create("short", lifetime_days=1)
        self.assertIsNotNone(self.svc.authenticate(created.token))
        self.clock.advance(86400 + 1)
        self.assertIsNone(self.svc.authenticate(created.token))
        self.assertEqual(self.svc.list_tokens()[0]["status"], "expired")

    def test_revocation_is_immediate_and_idempotent(self):
        created = self.svc.create("viewer")
        self.assertIsNotNone(self.svc.authenticate(created.token))
        self.assertTrue(self.svc.revoke(created.token_id))
        self.assertIsNone(self.svc.authenticate(created.token))
        self.assertFalse(self.svc.revoke(created.token_id))
        self.assertEqual(self.svc.list_tokens()[0]["status"], "revoked")
        kinds = [r[0] for r in self.db.query("SELECT kind FROM lifecycle_records ORDER BY seq")]
        self.assertEqual(kinds, ["token_created", "token_revoked"])

    def test_list_has_no_secret_material(self):
        self.svc.create("viewer")
        listing = self.svc.list_tokens()[0]
        self.assertNotIn("token_hash", listing)
        self.assertNotIn("token", listing)

    def test_invalid_requests_rejected(self):
        for bad in ("", " bad", "x" * 65, "has space"):
            with self.assertRaises(AuthError):
                self.svc.create(bad)
        with self.assertRaises(AuthError):
            self.svc.create("ok", ["cameras:write"])
        with self.assertRaises(AuthError):
            self.svc.create("ok", lifetime_days=0)
        with self.assertRaises(AuthError):
            self.svc.create("ok", lifetime_days=366)
        with self.assertRaises(AuthError):
            self.svc.revoke("not-an-id")

    def test_two_tokens_independent(self):
        a, b = self.svc.create("a"), self.svc.create("b")
        self.assertNotEqual(a.token, b.token)
        self.svc.revoke(a.token_id)
        self.assertIsNone(self.svc.authenticate(a.token))
        self.assertIsNotNone(self.svc.authenticate(b.token))

    def test_survives_reopen(self):
        created = self.svc.create("viewer")
        self.db.close()
        db2 = Database(self.path)
        self.addCleanup(db2.close)
        svc2 = TokenService(db2, self.policy, None, self.clock.utc, self.clock.monotonic)
        self.assertIsNotNone(svc2.authenticate(created.token))


class DenialTests(AuthBase):
    def test_malformed_and_unknown_denied(self):
        created = self.svc.create("viewer")
        for bad in ("", "abc", "Bearer x", "svt_zzzzzzzzzzzz_" + "A" * 43, "x" * 500, created.token.upper()):
            self.assertIsNone(self.svc.authenticate(bad))
        unknown = "svt_" + "0" * 12 + "_" + "A" * 43
        self.assertIsNone(self.svc.authenticate(unknown))

    def test_wrong_secret_denied(self):
        created = self.svc.create("viewer")
        self.assertIsNone(self.svc.authenticate(self.wrong(created)))

    def test_database_failure_denies(self):
        created = self.svc.create("viewer")
        self.db.close()
        self.assertIsNone(self.svc.authenticate(created.token))


class RateLimitTests(AuthBase):
    def test_cooldown_after_max_failures_blocks_even_the_right_secret(self):
        created = self.svc.create("viewer")
        for _ in range(3):
            self.assertIsNone(self.svc.authenticate(self.wrong(created)))
        self.assertIsNone(self.svc.authenticate(created.token))  # correct secret, but token id is cooling down
        self.clock.advance(119)
        self.assertIsNone(self.svc.authenticate(created.token))
        self.clock.advance(2)
        self.assertIsNotNone(self.svc.authenticate(created.token))

    def test_failures_outside_window_do_not_accumulate(self):
        created = self.svc.create("viewer")
        for _ in range(2):
            self.svc.authenticate(self.wrong(created))
            self.clock.advance(61)
        self.svc.authenticate(self.wrong(created))
        self.assertIsNotNone(self.svc.authenticate(created.token))

    def test_other_tokens_unaffected_and_no_ip_state(self):
        a, b = self.svc.create("a"), self.svc.create("b")
        for _ in range(3):
            self.svc.authenticate(self.wrong(a))
        self.assertIsNone(self.svc.authenticate(a.token))
        self.assertIsNotNone(self.svc.authenticate(b.token))

    def test_success_clears_failures(self):
        created = self.svc.create("viewer")
        for _ in range(2):
            self.svc.authenticate(self.wrong(created))
        self.assertIsNotNone(self.svc.authenticate(created.token))
        for _ in range(2):
            self.svc.authenticate(self.wrong(created))
        self.assertIsNotNone(self.svc.authenticate(created.token))  # counter restarted

    def test_revoked_token_reuse_counts_as_failure(self):
        created = self.svc.create("viewer")
        self.svc.revoke(created.token_id)
        for _ in range(3):
            self.svc.authenticate(created.token)
        reasons = [e.evidence.get("reason") for e in self.events.recent(10)]
        self.assertIn("revoked", reasons)
        self.assertTrue(any(e.evidence.get("cooldown_seconds") for e in self.events.recent(10)))

    def test_unknown_tokens_create_no_per_attacker_state(self):
        for i in range(500):
            self.svc.authenticate("svt_%012x_%s" % (i, "A" * 43))
        self.assertEqual(self.svc._failures, {})
        self.assertEqual(self.svc._cooldown, {})


class AuditTests(AuthBase):
    def test_failure_emits_authentication_event_without_secrets(self):
        created = self.svc.create("viewer")
        self.svc.authenticate(self.wrong(created))
        event = self.events.recent(1)[0]
        self.assertEqual(event.category, Category.AUTHENTICATION)
        self.assertEqual(event.detection_source, Source.API)
        self.assertEqual(event.classification, Classification.OBSERVATION)  # never presented as a confirmed attack
        self.assertEqual(event.evidence["token_id"], created.token_id)
        self.assertNotIn(created.token.split("_", 2)[2], repr(event.to_record()))
        self.assertTrue(self.events.verify().ok)

    def test_unknown_token_audit_is_rate_limited(self):
        for i in range(50):
            self.svc.authenticate("svt_%012x_%s" % (i, "A" * 43))
        self.assertEqual(self.events.count(), 1)
        self.clock.advance(61)
        self.svc.authenticate("garbage")
        self.assertEqual(self.events.count(), 2)
        self.assertEqual(self.events.recent(1)[0].evidence["suppressed_since_last"], "49")

    def test_audit_failure_does_not_break_authentication(self):
        def broken(event):
            raise RuntimeError("sink down")

        svc = TokenService(self.db, self.policy, broken, self.clock.utc, self.clock.monotonic)
        created = svc.create("viewer")
        with self.assertLogs("securevision.auth", level=logging.ERROR):
            self.assertIsNone(svc.authenticate(self.wrong(created)))
        self.assertIsNotNone(svc.authenticate(created.token))


class ApiIntegrationTests(AuthBase):
    def test_api_serves_only_with_a_valid_database_token(self):
        class Data:
            def list_cameras(self):
                return []

            def get_camera(self, cid):
                return None

            def get_health(self, cid):
                return None

            def list_events(self, limit):
                return []

        created = self.svc.create("viewer", ["cameras:read"])
        server = ApiServer("127.0.0.1", 0, self.svc, Data())
        server.start()
        self.addCleanup(server.stop)
        host, port = server.address

        def get(path, token):
            conn = http.client.HTTPConnection(host, port, timeout=5)
            conn.request("GET", path, headers={"Host": f"127.0.0.1:{port}", "Authorization": f"Bearer {token}"})
            status = conn.getresponse().status
            conn.close()
            return status

        self.assertEqual(get("/api/v1/cameras", created.token), 200)
        self.assertEqual(get("/api/v1/events", created.token), 403)  # scope not granted
        self.assertEqual(get("/api/v1/cameras", self.wrong(created)), 401)
        self.svc.revoke(created.token_id)
        self.assertEqual(get("/api/v1/cameras", created.token), 401)


if __name__ == "__main__":
    unittest.main()
