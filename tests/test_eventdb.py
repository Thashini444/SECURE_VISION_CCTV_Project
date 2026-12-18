import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from securevision.db import Database
from securevision.eventdb import (GENESIS_HASH, EventIntegrityError, LifecycleLog, SqliteEventStore, _entry_hash,
                                  jsonl_sources)
from securevision.events import (Category, Classification, EventError, EventStore, Severity, Source,
                                 confirm_incident, new_event)

KEY = bytes(range(32))


def make_event(n=0, classification=Classification.OBSERVATION, category=Category.CONNECTIVITY):
    return new_event(camera_id="cam-01", category=category, severity=Severity.LOW, source=Source.HEALTH_MONITOR,
                     classification=classification, evidence={"detail": f"event {n}"})


class Base(unittest.TestCase):
    mode = "hmac"

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)
        self.path = self.dir / "sv.db"
        self.db = Database(self.path, create=True)
        self.addCleanup(self.db.close)
        self.store = SqliteEventStore(self.db, self.mode, KEY if self.mode == "hmac" else None)

    def raw(self, sql, params=()):
        con = sqlite3.connect(self.path)
        try:
            con.execute(sql, params)
            con.commit()
        finally:
            con.close()

    def tamper(self, sql, params=()):
        # A same-user attacker can drop the triggers; the chain must still catch the change.
        for trig in ("events_no_update", "events_no_delete"):
            self.raw("DROP TRIGGER IF EXISTS " + trig)
        self.raw(sql, params)


class ChainChecks:
    """Behaviour shared by both integrity modes."""

    def test_empty_chain_verifies(self):
        result = self.store.verify()
        self.assertTrue(result.ok)
        self.assertEqual(result.checked, 0)

    def test_append_and_verify(self):
        for i in range(5):
            self.store.append(make_event(i))
        result = self.store.verify()
        self.assertTrue(result.ok, result.detail)
        self.assertEqual(result.checked, 5)
        self.assertEqual(self.store.count(), 5)

    def test_recent_newest_first_and_bounded(self):
        events = [make_event(i) for i in range(5)]
        for e in events:
            self.store.append(e)
        self.assertEqual([e.event_id for e in self.store.recent(3)], [e.event_id for e in reversed(events)][:3])
        with self.assertRaises(EventError):
            self.store.recent(0)
        with self.assertRaises(EventError):
            self.store.recent(10_000)

    def test_confirmation_appends_and_replaces_in_view(self):
        suspected = make_event(classification=Classification.SUSPECTED_THREAT, category=Category.SUSPECTED_TAMPERING)
        self.store.append(suspected)
        self.store.append(confirm_incident(suspected, "operator1"))
        self.assertEqual(self.store.count(), 2)  # nothing rewritten
        view = self.store.recent(10)
        self.assertEqual(len(view), 1)
        self.assertEqual(view[0].classification, Classification.CONFIRMED_INCIDENT)
        self.assertTrue(self.store.verify().ok)

    def test_survives_reopen(self):
        self.store.append(make_event(1))
        self.db.close()
        db2 = Database(self.path)
        self.addCleanup(db2.close)
        store2 = SqliteEventStore(db2, self.mode, KEY if self.mode == "hmac" else None)
        store2.append(make_event(2))
        self.assertTrue(store2.verify().ok)
        self.assertEqual(store2.count(), 2)

    def test_edit_detected(self):
        for i in range(4):
            self.store.append(make_event(i))
        self.tamper("UPDATE events SET record_json = replace(record_json, 'event 1', 'event X') WHERE seq = 2")
        result = self.store.verify()
        self.assertFalse(result.ok)
        self.assertEqual(result.bad_seq, 2)

    def test_delete_middle_detected(self):
        for i in range(4):
            self.store.append(make_event(i))
        self.tamper("DELETE FROM events WHERE seq = 2")
        self.assertFalse(self.store.verify().ok)

    def test_truncate_tail_detected(self):
        for i in range(4):
            self.store.append(make_event(i))
        self.tamper("DELETE FROM events WHERE seq = 4")
        result = self.store.verify()
        self.assertFalse(result.ok)
        self.assertIn("head", result.detail)

    def test_reorder_detected(self):
        for i in range(3):
            self.store.append(make_event(i))
        self.tamper("UPDATE events SET seq = 99 WHERE seq = 2")
        self.raw("UPDATE events SET seq = 2 WHERE seq = 3")
        self.raw("UPDATE events SET seq = 3 WHERE seq = 99")
        self.assertFalse(self.store.verify().ok)

    def test_invalid_record_content_detected(self):
        self.store.append(make_event(1))
        self.tamper("UPDATE events SET record_json = ? WHERE seq = 1", ("not json",))
        self.assertFalse(self.store.verify().ok)

    def test_mode_change_refused(self):
        other = "chain" if self.mode == "hmac" else "hmac"
        with self.assertRaises(EventIntegrityError):
            SqliteEventStore(self.db, other, KEY)


class HmacChainTests(ChainChecks, Base):
    mode = "hmac"

    def test_missing_key_fails_closed(self):
        with self.assertRaises(EventIntegrityError):
            SqliteEventStore(self.db, "hmac", None)

    def test_wrong_key_fails_verification_and_refuses_append(self):
        self.store.append(make_event(1))
        other = SqliteEventStore(self.db, "hmac", bytes(32))
        self.assertFalse(other.verify().ok)
        with self.assertRaises(EventIntegrityError):
            other.append(make_event(2))

    def test_attacker_without_key_cannot_recompute_chain(self):
        self.store.append(make_event(1))
        row = self.db.query("SELECT record_json FROM events WHERE seq = 1")[0][0]
        forged = row.replace("event 1", "forged")
        new_hash = _entry_hash(1, GENESIS_HASH, forged)
        self.tamper("UPDATE events SET record_json=?, entry_hash=? WHERE seq=1", (forged, new_hash))
        self.raw("INSERT OR REPLACE INTO meta(key, value) VALUES ('head_hash', ?)", (new_hash,))
        result = self.store.verify()
        self.assertFalse(result.ok)
        self.assertIn("authentication", result.detail)

    def test_head_tamper_blocks_append(self):
        self.store.append(make_event(1))
        self.raw("INSERT OR REPLACE INTO meta(key, value) VALUES ('head_seq', '0')")
        with self.assertRaises(EventIntegrityError):
            self.store.append(make_event(2))


class PlainChainTests(ChainChecks, Base):
    mode = "chain"

    def test_unkeyed_verification_states_its_limit(self):
        self.store.append(make_event(1))
        result = self.store.verify()
        self.assertTrue(result.ok)
        self.assertIn("unkeyed", result.detail)


class ImportTests(Base):
    def write_legacy(self, count=3):
        legacy_dir = self.dir / "legacy"
        legacy = EventStore(legacy_dir, max_records_per_file=10, backup_files=2)
        events = [make_event(i) for i in range(count)]
        for e in events:
            legacy.append(e)
        return legacy_dir, events

    def test_dry_run_changes_nothing(self):
        legacy_dir, _ = self.write_legacy(3)
        report = self.store.import_jsonl(jsonl_sources(legacy_dir), dry_run=True)
        self.assertEqual((report.total_lines, report.imported, report.duplicates, report.rejected), (3, 3, 0, 0))
        self.assertEqual(self.store.count(), 0)
        self.assertEqual(self.db.query("SELECT COUNT(*) FROM imported_lines"), [(0,)])

    def test_import_is_idempotent(self):
        legacy_dir, events = self.write_legacy(3)
        first = self.store.import_jsonl(jsonl_sources(legacy_dir), dry_run=False)
        second = self.store.import_jsonl(jsonl_sources(legacy_dir), dry_run=False)
        self.assertEqual(first.imported, 3)
        self.assertEqual((second.imported, second.duplicates), (0, 3))
        self.assertEqual(self.store.count(), 3)
        self.assertTrue(self.store.verify().ok)
        self.assertEqual({e.event_id for e in self.store.recent(10)}, {e.event_id for e in events})

    def test_sources_untouched(self):
        legacy_dir, _ = self.write_legacy(3)
        before = {p.name: p.read_bytes() for p in legacy_dir.iterdir()}
        self.store.import_jsonl(jsonl_sources(legacy_dir), dry_run=False)
        self.assertEqual({p.name: p.read_bytes() for p in legacy_dir.iterdir()}, before)

    def test_malformed_lines_rejected_and_reported(self):
        legacy_dir, _ = self.write_legacy(2)
        with open(legacy_dir / "events.jsonl", "a", encoding="utf-8") as handle:
            handle.write("not json\n" + json.dumps({"event_id": "x"}) + "\n")
        report = self.store.import_jsonl(jsonl_sources(legacy_dir), dry_run=False)
        self.assertEqual((report.imported, report.rejected), (2, 2))
        self.assertEqual(len(report.rejected_locations), 2)
        self.assertEqual(self.db.query("SELECT COUNT(*) FROM lifecycle_records WHERE kind = 'events_imported'"), [(1,)])

    def test_rotated_files_imported_oldest_first(self):
        legacy_dir, events = self.write_legacy(25)  # rotates at 10 per file
        self.assertTrue((legacy_dir / "events.1.jsonl").exists())
        report = self.store.import_jsonl(jsonl_sources(legacy_dir), dry_run=False)
        self.assertEqual(report.imported, 25)
        first = json.loads(self.db.query("SELECT record_json FROM events WHERE seq = 1")[0][0])
        self.assertEqual(first["event_id"], events[0].event_id)

    def test_missing_source_fails(self):
        with self.assertRaises(EventIntegrityError):
            self.store.import_jsonl([self.dir / "nope.jsonl"], dry_run=True)

    def test_import_into_readonly_database_dry_run_only(self):
        legacy_dir, _ = self.write_legacy(2)
        self.db.close()
        ro = Database(self.path, readonly=True)
        self.addCleanup(ro.close)
        store = SqliteEventStore(ro, "hmac", KEY)
        self.assertEqual(store.import_jsonl(jsonl_sources(legacy_dir), dry_run=True).imported, 2)


class LifecycleTests(Base):
    def test_append_and_recent(self):
        log = LifecycleLog(self.db)
        log.append("runtime_started", "controller", "pid=1")
        log.append("runtime_stopped", "controller")
        self.assertEqual([r["kind"] for r in log.recent(5)], ["runtime_stopped", "runtime_started"])

    def test_invalid_kind_rejected(self):
        with self.assertRaises(ValueError):
            LifecycleLog(self.db).append("Bad Kind!", "x")


if __name__ == "__main__":
    unittest.main()
