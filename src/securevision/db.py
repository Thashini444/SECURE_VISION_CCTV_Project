"""SQLite persistence layer (standard library only).

Rules:
  * Every statement passed to ``execute``/``query`` is a constant; values travel only as
    bound parameters (tested by an AST scan of the source tree).
  * Fail closed: a missing, corrupt, foreign or newer-schema database raises ``DatabaseError``.
    Nothing is repaired or recreated silently.
  * ``events`` and ``lifecycle_records`` are append-only (triggers abort UPDATE and DELETE).
    The triggers stop accidental or naive modification; they do not stop a same-user process
    that drops them. Tamper evidence comes from the hash chain (eventdb.py).
"""

from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Sequence

APPLICATION_ID = 0x53565344  # "SVSD"

_MIGRATION_1 = """
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE events (
    seq INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL,
    record_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    mac TEXT
);
CREATE INDEX idx_events_event_id ON events(event_id);
CREATE TABLE imported_lines (
    line_sha256 TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    imported_utc TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE health_state (
    camera_id TEXT PRIMARY KEY,
    state TEXT NOT NULL,
    failure_class TEXT NOT NULL,
    consecutive_failures INTEGER NOT NULL,
    last_connected_utc TEXT,
    last_stream_verified_utc TEXT,
    was_verified INTEGER NOT NULL,
    updated_utc TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE auth_tokens (
    token_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    scopes TEXT NOT NULL,
    created_utc TEXT NOT NULL,
    expires_utc TEXT NOT NULL,
    revoked_utc TEXT,
    last_used_utc TEXT
) WITHOUT ROWID;
CREATE TABLE lifecycle_records (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_utc TEXT NOT NULL,
    kind TEXT NOT NULL,
    subject TEXT NOT NULL,
    detail TEXT NOT NULL
);
CREATE TRIGGER events_no_update BEFORE UPDATE ON events BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
CREATE TRIGGER events_no_delete BEFORE DELETE ON events BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
CREATE TRIGGER lifecycle_no_update BEFORE UPDATE ON lifecycle_records BEGIN SELECT RAISE(ABORT, 'lifecycle records are append-only'); END;
CREATE TRIGGER lifecycle_no_delete BEFORE DELETE ON lifecycle_records BEGIN SELECT RAISE(ABORT, 'lifecycle records are append-only'); END;
"""

MIGRATIONS: tuple[str, ...] = (_MIGRATION_1,)
SCHEMA_VERSION = len(MIGRATIONS)
# PRAGMA values cannot be bound parameters. They are built once from integer constants, never from input.
_SET_APPLICATION_ID = "PRAGMA application_id=" + str(int(APPLICATION_ID))
_SET_USER_VERSION = "PRAGMA user_version=" + str(int(SCHEMA_VERSION))
_GET_PRAGMA = {"application_id": "PRAGMA application_id", "user_version": "PRAGMA user_version"}

EXPECTED_TABLES = frozenset({"meta", "events", "imported_lines", "health_state", "auth_tokens", "lifecycle_records"})
EXPECTED_TRIGGERS = frozenset({"events_no_update", "events_no_delete", "lifecycle_no_update", "lifecycle_no_delete"})


class DatabaseError(RuntimeError):
    """The database is missing, corrupt, foreign, too new, or an operation on it failed.

    The message never contains row data or SQL parameters.
    """


class Database:
    def __init__(self, path: Path, *, create: bool = False, readonly: bool = False) -> None:
        if create and readonly:
            raise DatabaseError("A database cannot be created read-only.")
        self._path = Path(path)
        self._lock = threading.RLock()
        exists = self._path.is_file()
        if not exists and not create:
            raise DatabaseError("Database file not found. Run 'securevision init' first.")
        if exists and create:
            raise DatabaseError("Database already exists; refusing to create over it.")
        try:
            if readonly:
                uri = self._path.resolve().as_uri() + "?mode=ro"
                self._conn = sqlite3.connect(uri, uri=True, isolation_level=None, check_same_thread=False, timeout=5.0)
            else:
                self._path.parent.mkdir(parents=True, exist_ok=True)
                self._conn = sqlite3.connect(str(self._path), isolation_level=None, check_same_thread=False, timeout=5.0)
        except sqlite3.Error:
            raise DatabaseError("Database could not be opened.") from None
        self._readonly = readonly
        try:
            self._configure()
            if create:
                self._initialise()
            else:
                self._validate_existing()
        except DatabaseError:
            self._conn.close()
            raise
        except sqlite3.Error:
            self._conn.close()
            raise DatabaseError("Database is corrupt or unreadable.") from None

    # ----------------------------------------------------------------- setup
    def _configure(self) -> None:
        c = self._conn
        c.execute("PRAGMA trusted_schema=OFF")
        c.execute("PRAGMA foreign_keys=ON")
        c.execute("PRAGMA busy_timeout=5000")
        if not self._readonly:
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA synchronous=FULL")

    def _pragma_int(self, name: str) -> int:
        return int(self._conn.execute(_GET_PRAGMA[name]).fetchone()[0])

    def _initialise(self) -> None:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            for script in MIGRATIONS:
                for statement in _split_script(script):
                    self._conn.execute(statement)
            self._conn.execute(_SET_APPLICATION_ID)
            self._conn.execute(_SET_USER_VERSION)
            self._conn.execute("COMMIT")
        except BaseException:
            self._conn.execute("ROLLBACK")
            raise
        self._validate_existing()

    def _validate_existing(self) -> None:
        if self._pragma_int("application_id") != APPLICATION_ID:
            raise DatabaseError("File is not a SecureVision database.")
        version = self._pragma_int("user_version")
        if version > SCHEMA_VERSION:
            raise DatabaseError("Database schema is newer than this software supports.")
        if version != SCHEMA_VERSION:
            raise DatabaseError("Database schema is older than this software expects; no automatic migration is defined yet.")
        check = self._conn.execute("PRAGMA quick_check").fetchall()
        if check != [("ok",)]:
            raise DatabaseError("Database failed its integrity check.")
        tables = {r[0] for r in self._conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        triggers = {r[0] for r in self._conn.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
        if not EXPECTED_TABLES <= tables:
            raise DatabaseError("Database schema is invalid: required tables are missing.")
        if not EXPECTED_TRIGGERS <= triggers:
            raise DatabaseError("Database schema is invalid: append-only protections are missing.")

    # ----------------------------------------------------------------- access
    @property
    def path(self) -> Path:
        return self._path

    def query(self, sql: str, params: Sequence[object] | dict[str, object] = ()) -> list[tuple]:
        with self._lock:
            try:
                return self._conn.execute(sql, params).fetchall()
            except sqlite3.Error:
                raise DatabaseError("Database query failed.") from None

    def execute(self, sql: str, params: Sequence[object] | dict[str, object] = ()) -> int:
        """Run one write statement in its own transaction. Returns the affected row count."""
        with self.transaction() as tx:
            return tx.execute(sql, params).rowcount

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """BEGIN IMMEDIATE ... COMMIT, holding the lock. Any error rolls back and raises DatabaseError."""
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
            except sqlite3.Error:
                raise DatabaseError("Database is locked or read-only.") from None
            try:
                yield self._conn
                self._conn.execute("COMMIT")
            except DatabaseError:
                self._rollback()
                raise
            except sqlite3.Error:
                self._rollback()
                raise DatabaseError("Database write failed.") from None
            except BaseException:
                self._rollback()
                raise

    def _rollback(self) -> None:
        try:
            self._conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass

    @property
    def readonly(self) -> bool:
        return self._readonly

    @contextmanager
    def read_transaction(self) -> Iterator[sqlite3.Connection]:
        """A consistent read snapshot (works on read-only connections). Holds the lock."""
        with self._lock:
            try:
                self._conn.execute("BEGIN")
            except sqlite3.Error:
                raise DatabaseError("Database could not start a read transaction.") from None
            try:
                yield self._conn
            except sqlite3.Error:
                raise DatabaseError("Database read failed.") from None
            finally:
                self._rollback()

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except sqlite3.Error:
                pass


def _split_script(script: str) -> list[str]:
    """Split a migration into statements. Migrations are constants and contain no semicolons in literals,
    except inside trigger bodies, which are kept whole."""
    statements: list[str] = []
    current: list[str] = []
    in_trigger = False
    for line in script.strip().splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        current.append(line)
        if stripped.upper().startswith("CREATE TRIGGER"):
            in_trigger = True
        if in_trigger:
            if stripped.upper().endswith("END;"):
                statements.append("\n".join(current))
                current, in_trigger = [], False
        elif stripped.endswith(";"):
            statements.append("\n".join(current))
            current = []
    if current:
        raise DatabaseError("Malformed migration script.")
    return statements
