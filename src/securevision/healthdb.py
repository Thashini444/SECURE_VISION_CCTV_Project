"""SQLite persistence of per-camera health tracking (counters and timestamps).

The persisted ``state`` is history, not a live reading: after a restart the monitor reports
UNKNOWN until a real poll completes (see ``CameraHealthMonitor.restore``). Counters,
timestamps and the "was ever verified" flag are restored so a restart neither forgets a
camera that was failing nor loses the baseline used to judge a later authentication failure.
"""

from __future__ import annotations

from dataclasses import dataclass

from .db import Database


class HealthStoreError(RuntimeError):
    """Persisted health data is malformed."""


@dataclass(frozen=True)
class PersistedHealth:
    camera_id: str
    state: str
    failure_class: str
    consecutive_failures: int
    last_connected_utc: str | None
    last_stream_verified_utc: str | None
    was_verified: bool
    updated_utc: str


class SqliteHealthStore:
    def __init__(self, db: Database) -> None:
        self._db = db

    def save(self, row: PersistedHealth) -> None:
        self._db.execute(
            "INSERT OR REPLACE INTO health_state(camera_id, state, failure_class, consecutive_failures, "
            "last_connected_utc, last_stream_verified_utc, was_verified, updated_utc) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                row.camera_id, row.state, row.failure_class, int(row.consecutive_failures),
                row.last_connected_utc, row.last_stream_verified_utc, 1 if row.was_verified else 0, row.updated_utc,
            ),
        )

    def load_all(self) -> dict[str, PersistedHealth]:
        rows = self._db.query(
            "SELECT camera_id, state, failure_class, consecutive_failures, last_connected_utc, "
            "last_stream_verified_utc, was_verified, updated_utc FROM health_state"
        )
        result: dict[str, PersistedHealth] = {}
        for camera_id, state, failure, count, connected, verified_at, was_verified, updated in rows:
            if (
                not isinstance(camera_id, str) or not isinstance(state, str) or not isinstance(failure, str)
                or not isinstance(count, int) or count < 0 or was_verified not in (0, 1) or not isinstance(updated, str)
            ):
                raise HealthStoreError("A persisted health record is malformed.")
            result[camera_id] = PersistedHealth(camera_id, state, failure, count, connected, verified_at, bool(was_verified), updated)
        return result

    def count(self) -> int:
        return int(self._db.query("SELECT COUNT(*) FROM health_state")[0][0])
