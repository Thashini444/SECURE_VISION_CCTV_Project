"""Local security event model and bounded event store.

Three levels are kept separate:
  * OBSERVATION         -- something was measured (e.g. a camera stopped answering).
  * SUSPECTED_THREAT    -- an observation that may indicate hostile activity. Unverified.
  * CONFIRMED_INCIDENT  -- verified by an operator. Only ``confirm_incident`` can produce this.

Automated code cannot create a CONFIRMED_INCIDENT: ``new_event`` refuses it.

Storage limits and honesty:
  * Records are appended to local JSON Lines files and rotated by size and count, so disk use is bounded.
  * This is NOT an immutable or tamper-evident log. Anyone with write access to the directory can
    edit or delete records, and the controller does not sign or hash-chain them. Tamper-evidence
    (hash chaining, signing, off-host copies) is a planned later control, not something this module provides.
  * Timestamps are UTC ISO-8601 strings. Elapsed-time logic elsewhere uses the monotonic clock.
"""

from __future__ import annotations

import json
import os
import re
import threading
import uuid
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Callable, Mapping

from .cameras import utc_now
from .paths import ensure_private_dir, write_private_file_mode
from .redaction import redact

SYSTEM_SOURCE_ID = "system"
MAX_EVIDENCE_ITEMS = 8
MAX_EVIDENCE_KEY = 32
MAX_EVIDENCE_VALUE = 256
MAX_READ_LIMIT = 200
_CAMERA_ID_RE = re.compile(r"^(?:[a-z0-9][a-z0-9_-]{0,31}|system)$")
_KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
_OPERATOR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


class Category(str, Enum):
    CONNECTIVITY = "connectivity"
    AUTHENTICATION = "authentication"
    STREAM = "stream"
    POLICY_VIOLATION = "policy_violation"
    SUSPECTED_TAMPERING = "suspected_tampering"
    RECOVERY = "recovery"
    CONFIGURATION = "configuration"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Source(str, Enum):
    HEALTH_MONITOR = "health_monitor"
    CONNECTION_MANAGER = "connection_manager"
    API = "api"
    OPERATOR = "operator"


class Classification(str, Enum):
    OBSERVATION = "observation"
    SUSPECTED_THREAT = "suspected_threat"
    CONFIRMED_INCIDENT = "confirmed_incident"


class Verification(str, Enum):
    UNVERIFIED = "unverified"
    OPERATOR_CONFIRMED = "operator_confirmed"
    OPERATOR_REJECTED = "operator_rejected"


class Lifecycle(str, Enum):
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"


class EventError(ValueError):
    """Raised for invalid event data or forbidden classification transitions."""


@dataclass(frozen=True)
class SecurityEvent:
    event_id: str
    timestamp_utc: str
    camera_id: str
    category: Category
    severity: Severity
    detection_source: Source
    classification: Classification
    verification: Verification
    lifecycle: Lifecycle
    correlation_id: str
    evidence: Mapping[str, str]

    def to_record(self) -> dict[str, object]:
        return {
            "event_id": self.event_id,
            "timestamp_utc": self.timestamp_utc,
            "camera_id": self.camera_id,
            "category": self.category.value,
            "severity": self.severity.value,
            "detection_source": self.detection_source.value,
            "classification": self.classification.value,
            "verification": self.verification.value,
            "lifecycle": self.lifecycle.value,
            "correlation_id": self.correlation_id,
            "evidence": dict(self.evidence),
        }

    @classmethod
    def from_record(cls, record: Mapping[str, object]) -> "SecurityEvent":
        try:
            return cls(
                event_id=str(record["event_id"]),
                timestamp_utc=str(record["timestamp_utc"]),
                camera_id=str(record["camera_id"]),
                category=Category(record["category"]),
                severity=Severity(record["severity"]),
                detection_source=Source(record["detection_source"]),
                classification=Classification(record["classification"]),
                verification=Verification(record["verification"]),
                lifecycle=Lifecycle(record["lifecycle"]),
                correlation_id=str(record["correlation_id"]),
                evidence=dict(record.get("evidence", {})),  # type: ignore[arg-type]
            )
        except (KeyError, ValueError, TypeError) as exc:
            raise EventError("Stored event record is malformed.") from exc


def sanitize_evidence(evidence: Mapping[str, object] | None) -> dict[str, str]:
    """Bound and redact evidence. Values are stringified, truncated and passed through the redactor."""
    if not evidence:
        return {}
    if len(evidence) > MAX_EVIDENCE_ITEMS:
        raise EventError(f"Evidence may hold at most {MAX_EVIDENCE_ITEMS} items.")
    cleaned: dict[str, str] = {}
    for key, value in evidence.items():
        if not isinstance(key, str) or not _KEY_RE.fullmatch(key):
            raise EventError("Evidence keys must be lowercase identifiers.")
        text = redact(str(value))
        cleaned[key] = text[:MAX_EVIDENCE_VALUE]
    return cleaned


def new_event(
    *,
    camera_id: str | None,
    category: Category,
    severity: Severity,
    source: Source,
    classification: Classification,
    evidence: Mapping[str, object] | None = None,
    correlation_id: str | None = None,
    clock: Callable[[], str] = utc_now,
) -> SecurityEvent:
    """Create an event. Refuses CONFIRMED_INCIDENT: that requires ``confirm_incident``."""
    if classification is Classification.CONFIRMED_INCIDENT:
        raise EventError("Automated code cannot create confirmed incidents; an operator must confirm an event.")
    camera = SYSTEM_SOURCE_ID if camera_id is None else camera_id
    if not _CAMERA_ID_RE.fullmatch(camera):
        raise EventError("camera_id is invalid.")
    return SecurityEvent(
        event_id=uuid.uuid4().hex,
        timestamp_utc=clock(),
        camera_id=camera,
        category=category,
        severity=severity,
        detection_source=source,
        classification=classification,
        verification=Verification.UNVERIFIED,
        lifecycle=Lifecycle.OPEN,
        correlation_id=correlation_id or uuid.uuid4().hex,
        evidence=sanitize_evidence(evidence),
    )


def confirm_incident(event: SecurityEvent, operator_id: str, clock: Callable[[], str] = utc_now) -> SecurityEvent:
    """Operator action: promote a SUSPECTED_THREAT to a CONFIRMED_INCIDENT. Returns the updated record."""
    if not isinstance(operator_id, str) or not _OPERATOR_RE.fullmatch(operator_id):
        raise EventError("A valid operator identifier is required to confirm an incident.")
    if event.classification is not Classification.SUSPECTED_THREAT:
        raise EventError("Only suspected threats can be confirmed as incidents.")
    evidence = {**event.evidence, "confirmed_by": operator_id, "confirmed_at": clock()}
    return SecurityEvent(
        event_id=event.event_id,
        timestamp_utc=event.timestamp_utc,
        camera_id=event.camera_id,
        category=event.category,
        severity=event.severity,
        detection_source=event.detection_source,
        classification=Classification.CONFIRMED_INCIDENT,
        verification=Verification.OPERATOR_CONFIRMED,
        lifecycle=event.lifecycle,
        correlation_id=event.correlation_id,
        evidence=sanitize_evidence(evidence),
    )


class EventStore:
    """Bounded, append-only local event store with size- and count-based rotation.

    Total retained records <= max_records_per_file * (backup_files + 1).
    """

    def __init__(self, directory: Path, max_records_per_file: int = 1000, backup_files: int = 4) -> None:
        if not (10 <= max_records_per_file <= 100_000):
            raise EventError("max_records_per_file must be between 10 and 100000.")
        if not (0 <= backup_files <= 20):
            raise EventError("backup_files must be between 0 and 20.")
        self._dir = ensure_private_dir(Path(directory))
        self._max = max_records_per_file
        self._backups = backup_files
        self._lock = threading.Lock()
        self._current = self._dir / "events.jsonl"
        self._count = self._count_lines(self._current)

    @property
    def capacity(self) -> int:
        return self._max * (self._backups + 1)

    def append(self, event: SecurityEvent) -> None:
        line = json.dumps(event.to_record(), sort_keys=True, separators=(",", ":"))
        with self._lock:
            if self._count >= self._max:
                self._rotate()
            with open(self._current, "a", encoding="utf-8") as handle:
                handle.write(line + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            write_private_file_mode(self._current)
            self._count += 1

    def recent(self, limit: int = 50) -> list[SecurityEvent]:
        """Newest first. Later records for the same event_id (confirmations) replace earlier ones."""
        if not (1 <= limit <= MAX_READ_LIMIT):
            raise EventError(f"limit must be between 1 and {MAX_READ_LIMIT}.")
        with self._lock:
            files = [self._current] + [self._dir / f"events.{i}.jsonl" for i in range(1, self._backups + 1)]
            lines: list[str] = []
            for path in files:
                if path.exists():
                    lines.extend(path.read_text(encoding="utf-8").splitlines())
        latest: dict[str, SecurityEvent] = {}
        order: list[str] = []
        for raw in reversed(lines):  # newest first
            if not raw.strip():
                continue
            try:
                event = SecurityEvent.from_record(json.loads(raw))
            except (json.JSONDecodeError, EventError):
                continue  # skip damaged lines rather than failing the whole read
            if event.event_id not in latest:
                latest[event.event_id] = event
                order.append(event.event_id)
            if len(order) >= limit:
                break
        return [latest[event_id] for event_id in order]

    def _rotate(self) -> None:
        oldest = self._dir / f"events.{self._backups}.jsonl"
        if self._backups == 0:
            self._current.unlink(missing_ok=True)
        else:
            if oldest.exists():
                oldest.unlink()
            for index in range(self._backups - 1, 0, -1):
                src = self._dir / f"events.{index}.jsonl"
                if src.exists():
                    os.replace(src, self._dir / f"events.{index + 1}.jsonl")
            os.replace(self._current, self._dir / "events.1.jsonl")
        self._count = 0

    @staticmethod
    def _count_lines(path: Path) -> int:
        if not path.exists():
            return 0
        with open(path, encoding="utf-8") as handle:
            return sum(1 for _ in handle)
