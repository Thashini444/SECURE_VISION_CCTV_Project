import unittest

from securevision.sessions import SESSION_ID_RE, SessionStore


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class SessionStoreTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.store = SessionStore(idle_seconds=900, absolute_seconds=28800, max_sessions=3, monotonic=self.clock)

    def test_create_and_get(self):
        sid, view = self.store.create("aaaaaaaaaaaa", "viewer")
        self.assertRegex(sid, SESSION_ID_RE)
        session, got = self.store.get(sid)
        self.assertEqual((session.token_id, session.principal), ("aaaaaaaaaaaa", "viewer"))
        self.assertEqual(got.csrf_token, view.csrf_token)
        self.assertEqual(int(got.idle_remaining), 900)

    def test_ids_and_csrf_tokens_are_random_and_distinct(self):
        a, va = self.store.create("aaaaaaaaaaaa", "v")
        b, vb = self.store.create("aaaaaaaaaaaa", "v")
        self.assertNotEqual(a, b)
        self.assertNotEqual(va.csrf_token, vb.csrf_token)
        self.assertNotEqual(va.csrf_token, a)

    def test_raw_id_is_not_stored(self):
        sid, _ = self.store.create("aaaaaaaaaaaa", "v")
        self.assertNotIn(sid, self.store._sessions)
        self.assertNotIn(sid, repr(self.store._sessions))

    def test_unknown_or_malformed_ids_rejected(self):
        for bad in (None, "", "short", "x" * 43, "a" * 44, "../" + "a" * 40, 123):
            self.assertIsNone(self.store.get(bad))
        self.assertFalse(self.store.destroy("nope"))

    def test_idle_expiry(self):
        sid, _ = self.store.create("aaaaaaaaaaaa", "v")
        self.clock.now += 899
        self.assertIsNotNone(self.store.get(sid))
        self.clock.now += 2  # 901 s since the last activity
        self.assertIsNone(self.store.get(sid))
        self.assertEqual(len(self.store), 0)

    def test_reads_do_not_extend_idle_but_touch_does(self):
        sid, _ = self.store.create("aaaaaaaaaaaa", "v")
        for _ in range(4):
            self.clock.now += 200
            self.assertIsNotNone(self.store.get(sid))  # background polling: no touch
        self.clock.now += 200
        self.assertIsNone(self.store.get(sid))  # 1000 s of "polling" did not keep it alive
        sid, _ = self.store.create("aaaaaaaaaaaa", "v")
        for _ in range(5):
            self.clock.now += 200
            self.assertIsNotNone(self.store.get(sid, touch=True))  # user activity
        self.assertIsNotNone(self.store.get(sid))

    def test_absolute_expiry_is_never_extended(self):
        sid, _ = self.store.create("aaaaaaaaaaaa", "v")
        for _ in range(40):
            self.clock.now += 800
            if self.store.get(sid, touch=True) is None:
                break
        self.assertIsNone(self.store.get(sid, touch=True))
        self.assertLess(self.clock.now - 1000.0, 28800 + 800)

    def test_destroy_and_destroy_for_token(self):
        a, _ = self.store.create("aaaaaaaaaaaa", "v")
        b, _ = self.store.create("aaaaaaaaaaaa", "v")
        c, _ = self.store.create("bbbbbbbbbbbb", "w")
        self.assertTrue(self.store.destroy(a))
        self.assertFalse(self.store.destroy(a))
        self.assertEqual(self.store.destroy_for_token("aaaaaaaaaaaa"), 1)
        self.assertIsNone(self.store.get(b))
        self.assertIsNotNone(self.store.get(c))

    def test_cap_evicts_least_recently_active(self):
        ids = []
        for i in range(3):
            self.clock.now += 1
            ids.append(self.store.create(f"{i:012x}", "v")[0])
        self.clock.now += 1
        self.store.get(ids[0], touch=True)  # ids[1] is now the least recently active
        self.clock.now += 1
        newest, _ = self.store.create("ffffffffffff", "v")
        self.assertEqual(len(self.store), 3)
        self.assertIsNone(self.store.get(ids[1]))
        self.assertIsNotNone(self.store.get(ids[0]))
        self.assertIsNotNone(self.store.get(newest))

    def test_csrf_check(self):
        sid, view = self.store.create("aaaaaaaaaaaa", "v")
        session, _ = self.store.get(sid)
        self.assertTrue(session.check_csrf(view.csrf_token))
        for bad in (None, "", "x", view.csrf_token[:-1], 5):
            self.assertFalse(session.check_csrf(bad))

    def test_clear_ends_everything(self):
        sid, _ = self.store.create("aaaaaaaaaaaa", "v")
        self.store.clear()
        self.assertIsNone(self.store.get(sid))

    def test_invalid_configuration_refused(self):
        for kwargs in ({"idle_seconds": 0, "absolute_seconds": 10}, {"idle_seconds": 20, "absolute_seconds": 10},
                       {"idle_seconds": 5, "absolute_seconds": 10, "max_sessions": 0},
                       {"idle_seconds": 5, "absolute_seconds": 10, "max_sessions": 65}):
            with self.assertRaises(ValueError):
                SessionStore(**kwargs)


if __name__ == "__main__":
    unittest.main()
