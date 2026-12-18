import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from securevision.events import (
    Category,
    Classification,
    EventError,
    EventStore,
    Lifecycle,
    Severity,
    Source,
    Verification,
    confirm_incident,
    new_event,
    sanitize_evidence,
)

CLOCK = lambda: "2026-12-18T08:00:00+00:00"  # noqa: E731


def make(classification=Classification.OBSERVATION, camera="lobby-01", evidence=None):
    return new_event(
        camera_id=camera,
        category=Category.CONNECTIVITY,
        severity=Severity.LOW,
        source=Source.HEALTH_MONITOR,
        classification=classification,
        evidence=evidence if evidence is not None else {"detail": "unreachable"},
        clock=CLOCK,
    )


class EventModelTests(unittest.TestCase):
    def test_event_has_unique_id_utc_timestamp_and_lifecycle(self):
        a, b = make(), make()
        self.assertNotEqual(a.event_id, b.event_id)
        self.assertTrue(a.timestamp_utc.endswith("+00:00"))
        self.assertEqual(a.lifecycle, Lifecycle.OPEN)
        self.assertEqual(a.verification, Verification.UNVERIFIED)
        self.assertTrue(a.correlation_id)

    def test_automated_code_cannot_create_confirmed_incident(self):
        with self.assertRaises(EventError):
            make(classification=Classification.CONFIRMED_INCIDENT)

    def test_observation_and_suspicion_are_distinct_levels(self):
        self.assertEqual(make(Classification.SUSPECTED_THREAT).classification, Classification.SUSPECTED_THREAT)
        self.assertNotEqual(Classification.OBSERVATION, Classification.SUSPECTED_THREAT)

    def test_invalid_camera_identifier_rejected(self):
        for bad in ("../etc", "Lobby", "a b", "x" * 40):
            with self.subTest(camera=bad), self.assertRaises(EventError):
                make(camera=bad)

    def test_system_source_identifier_is_allowed(self):
        self.assertEqual(make(camera=None).camera_id, "system")
        self.assertEqual(make(camera="system").camera_id, "system")

    def test_record_round_trip(self):
        event = make()
        from securevision.events import SecurityEvent

        self.assertEqual(SecurityEvent.from_record(event.to_record()), event)

    def test_malformed_record_rejected(self):
        from securevision.events import SecurityEvent

        with self.assertRaises(EventError):
            SecurityEvent.from_record({"event_id": "x"})


class OperatorConfirmationTests(unittest.TestCase):
    def test_only_suspected_threats_can_be_confirmed(self):
        with self.assertRaises(EventError):
            confirm_incident(make(Classification.OBSERVATION), "operator.jane")

    def test_confirmation_requires_valid_operator_identifier(self):
        suspected = make(Classification.SUSPECTED_THREAT)
        for bad in ("", "../root", "bad operator", "x" * 70, None):
            with self.subTest(operator=bad), self.assertRaises(EventError):
                confirm_incident(suspected, bad)  # type: ignore[arg-type]

    def test_confirmation_creates_new_record_and_leaves_original_unchanged(self):
        suspected = make(Classification.SUSPECTED_THREAT)
        confirmed = confirm_incident(suspected, "operator.jane", clock=CLOCK)
        self.assertEqual(confirmed.classification, Classification.CONFIRMED_INCIDENT)
        self.assertEqual(confirmed.verification, Verification.OPERATOR_CONFIRMED)
        self.assertEqual(confirmed.event_id, suspected.event_id)
        self.assertEqual(suspected.classification, Classification.SUSPECTED_THREAT)  # frozen original
        self.assertEqual(confirmed.evidence["confirmed_by"], "operator.jane")


class EvidenceSanitisationTests(unittest.TestCase):
    def test_secrets_in_evidence_are_redacted(self):
        out = sanitize_evidence({"detail": "rtsp://admin:TOPSECRET@192.168.10.21/live password=HUNTER2"})
        self.assertNotIn("TOPSECRET", out["detail"])
        self.assertNotIn("HUNTER2", out["detail"])

    def test_values_are_truncated(self):
        out = sanitize_evidence({"detail": "a" * 5000})
        self.assertLessEqual(len(out["detail"]), 256)

    def test_too_many_items_rejected(self):
        with self.assertRaises(EventError):
            sanitize_evidence({f"k{i}": "v" for i in range(9)})

    def test_invalid_keys_rejected(self):
        for bad in ("Upper", "1start", "has space", "x" * 40, "../x"):
            with self.subTest(key=bad), self.assertRaises(EventError):
                sanitize_evidence({bad: "v"})

    def test_non_string_values_are_stringified(self):
        self.assertEqual(sanitize_evidence({"count": 3}), {"count": "3"})


class EventStoreTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name) / "events"

    def tearDown(self):
        self._tmp.cleanup()

    def test_append_and_read_newest_first(self):
        store = EventStore(self.dir, max_records_per_file=50, backup_files=1)
        first, second = make(), make()
        store.append(first)
        store.append(second)
        recent = store.recent(10)
        self.assertEqual([e.event_id for e in recent], [second.event_id, first.event_id])

    def test_limit_bounds_enforced(self):
        store = EventStore(self.dir, max_records_per_file=50, backup_files=1)
        for bad in (0, 201, -1):
            with self.subTest(limit=bad), self.assertRaises(EventError):
                store.recent(bad)

    def test_storage_is_bounded_under_sustained_writes(self):
        store = EventStore(self.dir, max_records_per_file=10, backup_files=2)
        for _ in range(200):
            store.append(make())
        self.assertEqual(store.capacity, 30)
        total = sum(1 for p in self.dir.glob("events*.jsonl") for _ in p.read_text(encoding="utf-8").splitlines())
        self.assertLessEqual(total, 30)
        self.assertLessEqual(len(store.recent(200)), 30)
        self.assertFalse((self.dir / "events.3.jsonl").exists())

    def test_rotation_with_zero_backups_keeps_only_current_file(self):
        store = EventStore(self.dir, max_records_per_file=10, backup_files=0)
        for _ in range(35):
            store.append(make())
        self.assertLessEqual(len(store.recent(200)), 10)
        self.assertFalse(list(self.dir.glob("events.*.jsonl")))

    def test_store_reopens_and_counts_existing_records(self):
        store = EventStore(self.dir, max_records_per_file=10, backup_files=1)
        for _ in range(7):
            store.append(make())
        reopened = EventStore(self.dir, max_records_per_file=10, backup_files=1)
        for _ in range(5):
            reopened.append(make())
        self.assertTrue((self.dir / "events.1.jsonl").exists(), "rotation must count records from before the restart")

    def test_confirmation_record_supersedes_original_on_read(self):
        store = EventStore(self.dir, max_records_per_file=50, backup_files=1)
        suspected = make(Classification.SUSPECTED_THREAT)
        store.append(suspected)
        store.append(confirm_incident(suspected, "operator.jane", clock=CLOCK))
        recent = store.recent(10)
        self.assertEqual(len(recent), 1)
        self.assertEqual(recent[0].classification, Classification.CONFIRMED_INCIDENT)

    def test_damaged_lines_are_skipped(self):
        store = EventStore(self.dir, max_records_per_file=50, backup_files=1)
        store.append(make())
        with open(self.dir / "events.jsonl", "a", encoding="utf-8") as handle:
            handle.write("{not json\n")
        self.assertEqual(len(store.recent(10)), 1)

    def test_store_parameters_validated(self):
        for kwargs in ({"max_records_per_file": 5}, {"max_records_per_file": 200_000}, {"backup_files": 99}):
            with self.subTest(kwargs=kwargs), self.assertRaises(EventError):
                EventStore(self.dir, **kwargs)

    @unittest.skipIf(os.name == "nt", "POSIX mode bits")
    def test_event_file_is_owner_only_on_posix(self):
        store = EventStore(self.dir, max_records_per_file=50, backup_files=1)
        store.append(make())
        self.assertEqual(stat.S_IMODE((self.dir / "events.jsonl").stat().st_mode), 0o600)

    def test_store_is_documented_as_not_tamper_evident(self):
        source = (Path(__file__).resolve().parents[1] / "src" / "securevision" / "events.py").read_text(encoding="utf-8")
        self.assertIn("NOT an immutable or tamper-evident log", source)


if __name__ == "__main__":
    unittest.main()
