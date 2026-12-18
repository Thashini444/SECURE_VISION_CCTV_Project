"""Camera health monitoring.

States (health):  UNKNOWN, CONNECTING, ONLINE, DEGRADED, OFFLINE, DISABLED.
Causes (failure): NONE, CONNECTIVITY, AUTHENTICATION, STREAM, UNVERIFIED,
                  UNAUTHORIZED_DESTINATION, CREDENTIAL.

Classification rules (kept deliberately conservative):
  * Connectivity failure  -> OBSERVATION. Counts toward the OFFLINE threshold. Never a threat.
  * Stream failure        -> OBSERVATION.
  * Credentials rejected  -> OBSERVATION, or SUSPECTED_THREAT (category suspected_tampering)
                             when the camera was previously verified. Never CONFIRMED.
  * Destination not approved -> SUSPECTED_THREAT (policy_violation). Never CONFIRMED.
  * Only an operator can confirm an incident (see events.confirm_incident).

Physical tamper detection (lens covering, cable cutting, enclosure opening) is NOT
implemented. Connectivity monitoring cannot establish it.

Timing: cooldowns and elapsed time use the monotonic clock. Persistent timestamps are UTC.
Duplicate suppression: an event is written only when health or cause changes, and an
identical (camera, category) event within the cooldown window is suppressed and counted.
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Protocol

from .cameras import CameraRegistry, RegistryError, utc_now
from .config import HealthPolicyConfig
from .connection import CameraConnectionManager, ConnectionResult, ConnectionStatus, SessionState
from .events import Category, Classification, EventStore, Severity, Source, new_event

log = logging.getLogger("securevision.health")


class HealthState(str, Enum):
    UNKNOWN = "unknown"
    CONNECTING = "connecting"
    ONLINE = "online"
    DEGRADED = "degraded"
    OFFLINE = "offline"
    DISABLED = "disabled"


class FailureClass(str, Enum):
    NONE = "none"
    CONNECTIVITY = "connectivity"
    AUTHENTICATION = "authentication"
    STREAM = "stream"
    UNVERIFIED = "unverified"
    UNAUTHORIZED_DESTINATION = "unauthorized_destination"
    CREDENTIAL = "credential"


@dataclass
class _Track:
    state: HealthState = HealthState.UNKNOWN
    failure: FailureClass = FailureClass.NONE
    consecutive_connectivity_failures: int = 0
    last_connected_utc: str | None = None
    last_stream_verified_utc: str | None = None
    was_verified: bool = False  # this camera has been operational since the monitor started


class HealthStateStore(Protocol):
    """Optional persistence for health tracking (see healthdb.SqliteHealthStore)."""

    def save(self, row) -> None: ...  # noqa: ANN001

    def load_all(self) -> dict: ...


class CameraHealthMonitor:
    def __init__(
        self,
        registry: CameraRegistry,
        manager: CameraConnectionManager,
        store: EventStore,
        policy: HealthPolicyConfig,
        monotonic: Callable[[], float] = time.monotonic,
        utc: Callable[[], str] = utc_now,
        state_store: HealthStateStore | None = None,
    ) -> None:
        self._state_store = state_store
        self._registry = registry
        self._manager = manager
        self._store = store
        self._policy = policy
        self._monotonic = monotonic
        self._utc = utc
        self._tracks: dict[str, _Track] = {}
        self._last_emit: dict[tuple[str, Category], float] = {}
        self._suppressed = 0
        self._lock = threading.RLock()

    def restore(self) -> int:
        """Reload persisted counters and timestamps. Returns the number of cameras restored.

        The persisted state is NOT reported as live: every restored camera starts UNKNOWN with no
        failure class until a real poll completes. Raises if the persisted data is malformed.
        """
        if self._state_store is None:
            return 0
        rows = self._state_store.load_all()
        with self._lock:
            for camera_id, row in rows.items():
                self._tracks[camera_id] = _Track(
                    consecutive_connectivity_failures=row.consecutive_failures,
                    last_connected_utc=row.last_connected_utc,
                    last_stream_verified_utc=row.last_stream_verified_utc,
                    was_verified=row.was_verified,
                )
        return len(rows)

    def _persist(self, camera_id: str, track: "_Track") -> None:
        if self._state_store is None:
            return
        from .healthdb import PersistedHealth

        try:
            self._state_store.save(PersistedHealth(
                camera_id, track.state.value, track.failure.value, track.consecutive_connectivity_failures,
                track.last_connected_utc, track.last_stream_verified_utc, track.was_verified, self._utc(),
            ))
        except Exception:  # persistence trouble must not stop monitoring; it is logged, never silent
            log.error("Health state for camera %s could not be persisted.", camera_id)

    @property
    def suppressed_events(self) -> int:
        with self._lock:
            return self._suppressed

    def snapshot(self, camera_id: str) -> dict[str, object]:
        with self._lock:
            track = self._tracks.get(camera_id, _Track())
            return {
                "health": track.state.value,
                "failure_class": track.failure.value,
                "consecutive_connectivity_failures": track.consecutive_connectivity_failures,
                "last_connected_utc": track.last_connected_utc,
                "last_stream_verified_utc": track.last_stream_verified_utc,
            }

    # ------------------------------------------------------------------ polling
    def poll_once(self) -> dict[str, HealthState]:
        results: dict[str, HealthState] = {}
        for camera in self._registry.list():
            try:
                if not camera.enabled:
                    results[camera.camera_id] = self.observe(
                        ConnectionResult(camera.camera_id, ConnectionStatus.DISABLED, SessionState.DISCONNECTED, 0, camera.endpoint(), "disabled")
                    )
                    continue
                self._registry.set_health(camera.camera_id, HealthState.CONNECTING.value)
                result = self._manager.connect(camera.camera_id)
                self._registry.get(camera.camera_id)  # raises if the camera was removed during the attempt
            except RegistryError:
                continue  # camera removed while polling: no result, no record
            results[camera.camera_id] = self.observe(result)
        return results

    # ------------------------------------------------------------------ classification
    def observe(self, result: ConnectionResult) -> HealthState:
        """Apply one connection result to the camera's health. Returns the resulting state."""
        cid = result.camera_id
        status = result.status
        if status in (ConnectionStatus.ALREADY_ACTIVE, ConnectionStatus.CANCELLED):
            with self._lock:
                return self._tracks.get(cid, _Track()).state  # no new information

        with self._lock:
            track = self._tracks.setdefault(cid, _Track())
            prev = (track.state, track.failure)
            now = self._utc()
            event_spec: tuple[Category, Severity, Classification, dict[str, object]] | None = None

            if status is ConnectionStatus.DISABLED:
                new_state, failure = HealthState.DISABLED, FailureClass.NONE

            elif status is ConnectionStatus.OPERATIONAL:
                new_state, failure = HealthState.ONLINE, FailureClass.NONE
                track.consecutive_connectivity_failures = 0
                track.last_connected_utc = now
                track.last_stream_verified_utc = now
                if prev[0] in (HealthState.OFFLINE, HealthState.DEGRADED):
                    event_spec = (Category.RECOVERY, Severity.INFO, Classification.OBSERVATION,
                                  {"previous_health": prev[0].value, "previous_failure": prev[1].value})
                track.was_verified = True

            elif status is ConnectionStatus.TCP_REACHABLE_ONLY:
                # Reachable is not operational. Report it as degraded and unverified, never as online.
                new_state, failure = HealthState.DEGRADED, FailureClass.UNVERIFIED
                track.consecutive_connectivity_failures = 0
                track.last_connected_utc = now
                event_spec = (Category.STREAM, Severity.LOW, Classification.OBSERVATION,
                              {"detail": "tcp reachable; credentials and stream not verified"})

            elif status is ConnectionStatus.RTSP_CAPABLE:
                # RTSP answered and the SDP advertises video, but no media was received: still not online.
                new_state, failure = HealthState.DEGRADED, FailureClass.UNVERIFIED
                track.consecutive_connectivity_failures = 0
                track.last_connected_utc = now
                event_spec = (Category.STREAM, Severity.LOW, Classification.OBSERVATION,
                              {"detail": "rtsp capable (video sdp advertised); media not verified"})

            elif status is ConnectionStatus.AUTH_FAILED:
                new_state, failure = HealthState.DEGRADED, FailureClass.AUTHENTICATION
                if track.was_verified:
                    event_spec = (Category.SUSPECTED_TAMPERING, Severity.HIGH, Classification.SUSPECTED_THREAT,
                                  {"detail": "credentials rejected after verified operation; credential change or tampering suspected, not confirmed"})
                else:
                    event_spec = (Category.AUTHENTICATION, Severity.MEDIUM, Classification.OBSERVATION,
                                  {"detail": "credentials rejected"})

            elif status is ConnectionStatus.STREAM_UNAVAILABLE:
                new_state, failure = HealthState.DEGRADED, FailureClass.STREAM
                track.last_connected_utc = now
                event_spec = (Category.STREAM, Severity.MEDIUM, Classification.OBSERVATION,
                              {"detail": "authenticated but stream unavailable"})

            elif status in (ConnectionStatus.UNREACHABLE, ConnectionStatus.TIMEOUT, ConnectionStatus.ERROR):
                track.consecutive_connectivity_failures += 1
                count = track.consecutive_connectivity_failures
                offline = count >= self._policy.offline_after_failures
                new_state = HealthState.OFFLINE if offline else HealthState.DEGRADED
                failure = FailureClass.CONNECTIVITY
                if prev != (new_state, failure):
                    event_spec = (Category.CONNECTIVITY, Severity.MEDIUM if offline else Severity.LOW, Classification.OBSERVATION,
                                  {"detail": status.value, "consecutive_failures": count})

            elif status is ConnectionStatus.UNAUTHORIZED:
                new_state, failure = HealthState.OFFLINE, FailureClass.UNAUTHORIZED_DESTINATION
                event_spec = (Category.POLICY_VIOLATION, Severity.HIGH, Classification.SUSPECTED_THREAT,
                              {"detail": "destination not approved; configuration change or unauthorised modification suspected, not confirmed"})

            elif status is ConnectionStatus.CREDENTIAL_UNAVAILABLE:
                new_state, failure = HealthState.DEGRADED, FailureClass.CREDENTIAL
                event_spec = (Category.CONFIGURATION, Severity.MEDIUM, Classification.OBSERVATION,
                              {"detail": "credential unavailable; connection not attempted"})

            else:  # unknown status: fail toward a visible, non-OK state
                new_state, failure = HealthState.DEGRADED, FailureClass.CONNECTIVITY

            track.state, track.failure = new_state, failure
            self._persist(cid, track)
            changed = prev != (new_state, failure)
            try:
                self._registry.set_health(cid, new_state.value, failure.value)
            except RegistryError:
                return new_state  # camera removed; nothing to record

            if changed and event_spec is not None:
                category, severity, classification, evidence = event_spec
                evidence = {**evidence, "health": new_state.value, "failure_class": failure.value, "endpoint": result.endpoint}
                self._emit(cid, category, severity, classification, evidence)
            return new_state

    # ------------------------------------------------------------------ events
    def _emit(self, camera_id: str, category: Category, severity: Severity, classification: Classification, evidence: dict[str, object]):
        key = (camera_id, category)
        now = self._monotonic()
        last = self._last_emit.get(key)
        if last is not None and now - last < self._policy.event_cooldown_seconds:
            self._suppressed += 1
            return None
        self._last_emit[key] = now
        event = new_event(
            camera_id=camera_id,
            category=category,
            severity=severity,
            source=Source.HEALTH_MONITOR,
            classification=classification,
            evidence=evidence,
            clock=self._utc,
        )
        self._store.append(event)
        return event


class HealthMonitorService:
    """Runs ``poll_once`` on a background thread until stopped.

    ``stop`` cancels in-flight attempts through ``shutdown_hook`` (normally the connection
    manager's ``shutdown``) so shutdown does not wait for long timeouts.
    """

    def __init__(
        self,
        monitor: CameraHealthMonitor,
        interval_seconds: float,
        shutdown_hook: Callable[[], None] | None = None,
        join_timeout_seconds: float = 5.0,
    ) -> None:
        if not (1.0 <= interval_seconds <= 3600.0):
            raise ValueError("interval_seconds must be between 1 and 3600.")
        self._monitor = monitor
        self._interval = interval_seconds
        self._shutdown_hook = shutdown_hook
        self._join_timeout = join_timeout_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._control = threading.Lock()

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        with self._control:
            if self.running:
                raise RuntimeError("Health monitor is already running.")
            self._stop.clear()
            self._thread = threading.Thread(target=self._loop, name="securevision-health", daemon=True)
            self._thread.start()

    def stop(self) -> bool:
        """Stop polling. Returns True if the worker thread exited within the join timeout."""
        with self._control:
            self._stop.set()
            if self._shutdown_hook is not None:
                self._shutdown_hook()
            thread = self._thread
        if thread is None:
            return True
        thread.join(self._join_timeout)
        return not thread.is_alive()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self._monitor.poll_once()
            except Exception as exc:  # keep monitoring other cycles; never leak detail
                log.error("health poll failed: %s", type(exc).__name__)
            if self._stop.wait(self._interval):
                break
