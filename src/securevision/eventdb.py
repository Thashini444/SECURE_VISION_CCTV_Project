"""SQLite-backed security event store with a verifiable hash chain, plus lifecycle records.

Chain: for the record at sequence ``n``,
    entry_hash = SHA-256( "n|prev_hash|record_json" ),  prev_hash = entry_hash of record n-1
(genesis prev_hash is 64 zeros). In ``hmac`` mode each row also stores HMAC-SHA256(key, entry_hash) and
the chain head (seq, hash) held in ``meta`` is MACed, so truncating the tail is detected too.

What this does and does not give you (see SECURITY_REVIEW_PHASE02 C-04):
  * ``chain`` mode detects accidental or naive edits only; whoever can write the file can recompute it.
  * ``hmac`` mode detects edits, deletions, reordering and truncation by anyone WITHOUT the key.
    A process running as the same Windows user can still unprotect the key through DPAPI.
  * Neither mode detects loss of the whole file, or a restored older copy. Off-host anchoring is future work.

Events are never deleted. There is no retention; growth is unbounded until a checkpointed design exists.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Sequence

from .cameras import utc_now
from .db import Database, DatabaseError
from .events import MAX_READ_LIMIT, EventError, SecurityEvent

log = logging.getLogger("securevision.eventdb")

GENESIS_HASH = "0" * 64
MAX_IMPORT_FILE_BYTES = 64 * 1024 * 1024
_KIND_RE = re.compile(r"^[a-z][a-z0-9_]{0,47}$")


class EventIntegrityError(RuntimeError):
    """The chain cannot be trusted or the configured integrity mode cannot be honoured."""


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    checked: int
    mode: str
    detail: str
    bad_seq: int | None = None


@dataclass
class ImportReport:
    total_lines: int = 0
    imported: int = 0
    duplicates: int = 0
    rejected: int = 0
    dry_run: bool = True
    rejected_locations: list[str] = field(default_factory=list)


def _canonical(event: SecurityEvent) -> str:
    return json.dumps(event.to_record(), sort_keys=True, separators=(",", ":"))


def _entry_hash(seq: int, prev_hash: str, record_json: str) -> str:
    return hashlib.sha256(f"{seq}|{prev_hash}|{record_json}".encode("utf-8")).hexdigest()


def _mac(key: bytes, entry_hash: str) -> str:
    return hmac.new(key, entry_hash.encode("ascii"), hashlib.sha256).hexdigest()


def _head_mac(key: bytes, seq: int, entry_hash: str) -> str:
    return hmac.new(key, f"head|{seq}|{entry_hash}".encode("ascii"), hashlib.sha256).hexdigest()


class SqliteEventStore:
    """Drop-in for ``EventStore``: ``append`` and ``recent`` have the same contract."""

    def __init__(self, db: Database, integrity: str = "hmac", key: bytes | None = None, clock: Callable[[], str] = utc_now) -> None:
        if integrity not in ("hmac", "chain"):
            raise EventIntegrityError("Unknown event integrity mode.")
        if integrity == "hmac" and not key:
            raise EventIntegrityError("hmac integrity mode requires the DPAPI-protected key; it is missing.")
        self._db = db
        self._mode = integrity
        self._key = key if integrity == "hmac" else None
        self._clock = clock
        self._ensure_meta()

    # ----------------------------------------------------------------- meta
    def _meta(self, key: str) -> str | None:
        rows = self._db.query("SELECT value FROM meta WHERE key = ?", (key,))
        return rows[0][0] if rows else None

    def _ensure_meta(self) -> None:
        stored = self._meta("chain_mode")
        if stored is None:
            if self._db.readonly:
                raise EventIntegrityError("The event chain has not been initialised.")
            with self._db.transaction() as tx:
                if tx.execute("SELECT value FROM meta WHERE key = ?", ("chain_mode",)).fetchone() is None:
                    tx.execute("INSERT INTO meta(key, value) VALUES (?, ?)", ("chain_mode", self._mode))
                    self._write_head(tx, 0, GENESIS_HASH)
            stored = self._meta("chain_mode")
        if stored != self._mode:
            raise EventIntegrityError(
                "Configured event_integrity does not match the existing chain; changing the mode is refused."
            )

    def _write_head(self, tx, seq: int, entry_hash: str) -> None:  # noqa: ANN001
        mac = _head_mac(self._key, seq, entry_hash) if self._key else ""
        for key, value in (("head_seq", str(seq)), ("head_hash", entry_hash), ("head_mac", mac)):
            tx.execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)", (key, value))

    def _read_head(self, tx) -> tuple[int, str]:  # noqa: ANN001
        values = {k: v for k, v in tx.execute("SELECT key, value FROM meta WHERE key IN (?, ?, ?)", ("head_seq", "head_hash", "head_mac"))}
        try:
            seq, entry_hash = int(values["head_seq"]), values["head_hash"]
        except (KeyError, ValueError):
            raise EventIntegrityError("The event chain head is missing or malformed.") from None
        if self._key is not None:
            expected = _head_mac(self._key, seq, entry_hash)
            if not hmac.compare_digest(expected, values.get("head_mac", "")):
                raise EventIntegrityError("The event chain head failed authentication; refusing to append.")
        return seq, entry_hash

    # ----------------------------------------------------------------- writes
    def _append_tx(self, tx, event: SecurityEvent) -> int:  # noqa: ANN001
        record_json = _canonical(event)
        head_seq, head_hash = self._read_head(tx)
        seq = head_seq + 1
        entry = _entry_hash(seq, head_hash, record_json)
        mac = _mac(self._key, entry) if self._key else None
        tx.execute(
            "INSERT INTO events(seq, event_id, record_json, prev_hash, entry_hash, mac) VALUES (?, ?, ?, ?, ?, ?)",
            (seq, event.event_id, record_json, head_hash, entry, mac),
        )
        self._write_head(tx, seq, entry)
        return seq

    def append(self, event: SecurityEvent) -> None:
        with self._db.transaction() as tx:
            self._append_tx(tx, event)

    # ----------------------------------------------------------------- reads
    @property
    def mode(self) -> str:
        return self._mode

    def count(self) -> int:
        return int(self._db.query("SELECT COUNT(*) FROM events")[0][0])

    def recent(self, limit: int = 50) -> list[SecurityEvent]:
        """Newest first. Later records for the same event_id (confirmations) replace earlier ones."""
        if not (1 <= limit <= MAX_READ_LIMIT):
            raise EventError(f"limit must be between 1 and {MAX_READ_LIMIT}.")
        rows = self._db.query(
            "SELECT record_json FROM events e WHERE seq = (SELECT MAX(seq) FROM events WHERE event_id = e.event_id) "
            "ORDER BY seq DESC LIMIT ?",
            (limit,),
        )
        events: list[SecurityEvent] = []
        for (record_json,) in rows:
            try:
                events.append(SecurityEvent.from_record(json.loads(record_json)))
            except (json.JSONDecodeError, EventError):
                log.error("A stored event record is malformed; skipped in this view (run 'events verify').")
        return events

    # ----------------------------------------------------------------- verification
    def verify(self) -> VerifyResult:
        mode = self._mode
        checked = 0
        expected_seq = 1
        prev = GENESIS_HASH
        try:
            with self._db.read_transaction() as cx:
                for seq, event_id, record_json, prev_hash, entry_hash, mac in cx.execute(
                    "SELECT seq, event_id, record_json, prev_hash, entry_hash, mac FROM events ORDER BY seq"
                ):
                    if seq != expected_seq:
                        return VerifyResult(False, checked, mode, "sequence gap or reorder (record missing or inserted)", expected_seq)
                    if prev_hash != prev:
                        return VerifyResult(False, checked, mode, "previous-hash link broken", seq)
                    if _entry_hash(seq, prev_hash, record_json) != entry_hash:
                        return VerifyResult(False, checked, mode, "record content does not match its hash", seq)
                    if self._key is not None:
                        if not mac or not hmac.compare_digest(_mac(self._key, entry_hash), mac):
                            return VerifyResult(False, checked, mode, "record authentication code invalid", seq)
                    try:
                        parsed = SecurityEvent.from_record(json.loads(record_json))
                    except (json.JSONDecodeError, EventError):
                        return VerifyResult(False, checked, mode, "record is not a valid security event", seq)
                    if parsed.event_id != event_id:
                        return VerifyResult(False, checked, mode, "event id column does not match the record", seq)
                    prev, expected_seq, checked = entry_hash, expected_seq + 1, checked + 1
                head = {k: v for k, v in cx.execute("SELECT key, value FROM meta WHERE key IN (?, ?, ?)", ("head_seq", "head_hash", "head_mac"))}
        except DatabaseError:
            return VerifyResult(False, checked, mode, "database could not be read")
        if head.get("head_seq") != str(checked) or head.get("head_hash") != prev:
            return VerifyResult(False, checked, mode, "chain head does not match the last record (truncation or tampering)", checked)
        if self._key is not None and not hmac.compare_digest(_head_mac(self._key, checked, prev), head.get("head_mac", "")):
            return VerifyResult(False, checked, mode, "chain head authentication code invalid", checked)
        note = "authenticated with the DPAPI-protected key" if self._key else "unkeyed: detects accidental or naive edits only"
        return VerifyResult(True, checked, mode, f"{checked} record(s) verified ({note})")

    # ----------------------------------------------------------------- import
    def import_jsonl(self, sources: Sequence[Path], dry_run: bool = True) -> ImportReport:
        """Import legacy JSONL events. Never modifies or deletes the source files. Idempotent per line."""
        report = ImportReport(dry_run=dry_run)
        seen: set[str] = set()
        pending: list[tuple[str, str, SecurityEvent]] = []
        known = {r[0] for r in self._db.query("SELECT line_sha256 FROM imported_lines")}
        for source in sources:
            source = Path(source)
            if not source.is_file():
                raise EventIntegrityError(f"Import source not found: {source.name}")
            if source.stat().st_size > MAX_IMPORT_FILE_BYTES:
                raise EventIntegrityError(f"Import source is too large: {source.name}")
            for number, raw in enumerate(source.read_text(encoding="utf-8").splitlines(), start=1):
                line = raw.strip()
                if not line:
                    continue
                report.total_lines += 1
                digest = hashlib.sha256(line.encode("utf-8")).hexdigest()
                if digest in known or digest in seen:
                    report.duplicates += 1
                    continue
                try:
                    event = SecurityEvent.from_record(json.loads(line))
                except (json.JSONDecodeError, EventError):
                    report.rejected += 1
                    if len(report.rejected_locations) < 20:
                        report.rejected_locations.append(f"{source.name}:{number}")
                    continue
                seen.add(digest)
                pending.append((digest, source.name, event))
        report.imported = len(pending)
        if dry_run or not pending:
            return report
        stamp = self._clock()
        with self._db.transaction() as tx:
            for digest, name, event in pending:
                self._append_tx(tx, event)
                tx.execute("INSERT INTO imported_lines(line_sha256, source, imported_utc) VALUES (?, ?, ?)", (digest, name, stamp))
        LifecycleLog(self._db, self._clock).append(
            "events_imported", "jsonl", f"imported={report.imported} duplicates={report.duplicates} rejected={report.rejected}"
        )
        return report


def jsonl_sources(directory: Path) -> list[Path]:
    """Legacy EventStore files, oldest first (events.N.jsonl ... events.1.jsonl, events.jsonl)."""
    directory = Path(directory)
    numbered = []
    for path in directory.glob("events.*.jsonl"):
        match = re.fullmatch(r"events\.(\d+)\.jsonl", path.name)
        if match:
            numbered.append((int(match.group(1)), path))
    files = [p for _, p in sorted(numbered, reverse=True)]
    current = directory / "events.jsonl"
    if current.is_file():
        files.append(current)
    return files


class LifecycleLog:
    """Append-only operational records (start, stop, token created or revoked, import). Never holds secrets."""

    def __init__(self, db: Database, clock: Callable[[], str] = utc_now) -> None:
        self._db = db
        self._clock = clock

    def append(self, kind: str, subject: str, detail: str = "") -> None:
        if not _KIND_RE.fullmatch(kind):
            raise ValueError("Invalid lifecycle kind.")
        self._db.execute(
            "INSERT INTO lifecycle_records(timestamp_utc, kind, subject, detail) VALUES (?, ?, ?, ?)",
            (self._clock(), kind, subject[:128], detail[:512]),
        )

    def recent(self, limit: int = 50) -> list[dict[str, object]]:
        rows = self._db.query(
            "SELECT seq, timestamp_utc, kind, subject, detail FROM lifecycle_records ORDER BY seq DESC LIMIT ?", (max(1, min(limit, 500)),)
        )
        return [dict(zip(("seq", "timestamp_utc", "kind", "subject", "detail"), r)) for r in rows]
