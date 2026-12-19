"""Camera connection manager.

Three distinct verification stages. Each is reported separately, and a camera is only
OPERATIONAL when the last stage succeeds:

  1. TCP reachability   -- the port accepts a connection. Says nothing about credentials or video.
  2. RTSP authentication -- the camera accepts the referenced credentials.
  3. Stream verification -- a video stream is actually available (media received).

A TCP-only transport therefore yields TCP_REACHABLE_ONLY, never OPERATIONAL. The RTSP transport (``rtsp.py``)
yields RTSP_CAPABLE when it only got as far as the stream description (SDP), which is deliberately NOT
operational. OPERATIONAL requires stage 3 to return OK, which the RTSP transport does only after SETUP, PLAY and
one structurally valid video frame (media verification is opt-in). A transport that sets ``probe_only = True``
closes its own connection when the check ends, so the manager may probe the camera again on the next poll.

Guarantees:
  * Destination is validated before every stage (defence against registry tampering and
    mid-attempt configuration changes). A changed endpoint aborts the attempt.
  * Each attempt has a monotonic operation budget. Per-stage timeouts are clipped to it.
  * TCP retries are bounded and use exponential backoff. Authentication failures are never retried.
  * Only one active attempt or session per camera. Duplicate requests are refused without contact.
  * Cancellation interrupts pending backoff waits. ``shutdown()`` cancels everything and closes sessions.
  * Every transport handle is closed on failure, cancellation and shutdown.
  * Exceptions are reduced to their class name before logging. Messages are never logged.

This module contains no camera protocol logic, no automatic port-mapping or NAT-traversal
logic, and no cloud connectivity. The shipped transport performs a TCP connect only, and nothing
in the automated suite connects to physical hardware.
"""

from __future__ import annotations

import ipaddress
import logging
import socket
import threading
import time
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Protocol

from .cameras import Camera, CameraRegistry, DestinationError, RegistryError, validate_ip_destination
from .config import CameraPolicyConfig
from .credentials import Credential, CredentialProvider, CredentialUnavailable

log = logging.getLogger("securevision.connection")

Address = ipaddress.IPv4Address | ipaddress.IPv6Address


class Stage(str, Enum):
    OK = "ok"
    UNREACHABLE = "unreachable"
    TIMEOUT = "timeout"
    AUTH_FAILED = "auth_failed"
    STREAM_UNAVAILABLE = "stream_unavailable"
    # RTSP answered, credentials were accepted (or not needed) and the SDP advertises video. No media was
    # set up or received, so this is NOT a verified stream.
    RTSP_CAPABLE = "rtsp_capable"
    UNSUPPORTED = "unsupported"
    ERROR = "error"


class SessionState(str, Enum):
    DISCONNECTED = "disconnected"
    CONNECTING = "connecting"
    TCP_REACHABLE = "tcp_reachable"
    AUTHENTICATED = "authenticated"
    OPERATIONAL = "operational"
    RTSP_CAPABLE = "rtsp_capable"  # terminal and not active: the camera is probed again on the next poll
    FAILED = "failed"
    CLOSED = "closed"


_ACTIVE_STATES = (SessionState.CONNECTING, SessionState.TCP_REACHABLE, SessionState.AUTHENTICATED, SessionState.OPERATIONAL)


class ConnectionStatus(str, Enum):
    OPERATIONAL = "operational"
    RTSP_CAPABLE = "rtsp_capable"
    TCP_REACHABLE_ONLY = "tcp_reachable_only"
    AUTH_FAILED = "auth_failed"
    STREAM_UNAVAILABLE = "stream_unavailable"
    UNREACHABLE = "unreachable"
    TIMEOUT = "timeout"
    DISABLED = "disabled"
    UNAUTHORIZED = "unauthorized"
    CREDENTIAL_UNAVAILABLE = "credential_unavailable"
    CANCELLED = "cancelled"
    ALREADY_ACTIVE = "already_active"
    ERROR = "error"


@dataclass(frozen=True)
class StageOutcome:
    stage: Stage
    handle: object | None = None


class Transport(Protocol):
    def tcp_check(self, address: Address, port: int, timeout_seconds: float) -> StageOutcome: ...

    def rtsp_authenticate(
        self, address: Address, port: int, stream_path: str, timeout_seconds: float, credential: Credential
    ) -> StageOutcome: ...

    def verify_stream(self, handle: object, timeout_seconds: float) -> StageOutcome: ...

    def close(self, handle: object) -> None: ...


class TcpReachabilityTransport:
    """TCP connect only. Sends no credentials and no protocol data.

    It can establish stage 1 only. Stages 2 and 3 report UNSUPPORTED, so a camera using
    this transport is never reported as operational.
    """

    def tcp_check(self, address: Address, port: int, timeout_seconds: float) -> StageOutcome:
        try:
            with socket.create_connection((str(address), port), timeout=timeout_seconds):
                return StageOutcome(Stage.OK)
        except socket.timeout:
            return StageOutcome(Stage.TIMEOUT)
        except OSError:
            return StageOutcome(Stage.UNREACHABLE)

    def rtsp_authenticate(self, address, port, stream_path, timeout_seconds, credential):  # noqa: ANN001
        return StageOutcome(Stage.UNSUPPORTED)

    def verify_stream(self, handle, timeout_seconds):  # noqa: ANN001
        return StageOutcome(Stage.UNSUPPORTED)

    def close(self, handle):  # noqa: ANN001
        return None


def backoff_schedule(max_attempts: int, base_seconds: float, cap_seconds: float) -> list[float]:
    """Delays inserted *between* attempts: base, 2*base, 4*base, ... capped. Length = attempts - 1."""
    return [min(base_seconds * (2**i), cap_seconds) for i in range(max_attempts - 1)]


@dataclass(frozen=True)
class ConnectionResult:
    camera_id: str
    status: ConnectionStatus
    state: SessionState
    attempts: int
    endpoint: str
    detail: str


@dataclass
class _Session:
    camera_id: str
    endpoint: str
    state: SessionState
    cancel: threading.Event
    handle: object | None = None
    reusable: bool = False  # True after a probe-only transport verified the stream: no live connection is held


WaitFn = Callable[[float, threading.Event], bool]


def _default_wait(seconds: float, cancel: threading.Event) -> bool:
    """Sleep up to ``seconds``. Return True if cancelled before the delay elapsed."""
    return cancel.wait(seconds)


class CameraConnectionManager:
    def __init__(
        self,
        registry: CameraRegistry,
        policy: CameraPolicyConfig,
        credentials: CredentialProvider,
        transport: Transport,
        wait: WaitFn = _default_wait,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._registry = registry
        self._policy = policy
        self._credentials = credentials
        self._transport = transport
        self._wait = wait
        self._monotonic = monotonic
        self._lock = threading.Lock()
        self._sessions: dict[str, _Session] = {}
        self._shut_down = False

    # ------------------------------------------------------------------ queries
    def state(self, camera_id: str) -> SessionState:
        with self._lock:
            session = self._sessions.get(camera_id)
            return session.state if session else SessionState.DISCONNECTED

    # ------------------------------------------------------------------ public control
    def connect(self, camera_id: str) -> ConnectionResult:
        camera = self._registry.get(camera_id)  # unknown IDs raise RegistryError before any contact
        endpoint = camera.endpoint()

        if not camera.enabled:
            return ConnectionResult(camera_id, ConnectionStatus.DISABLED, SessionState.DISCONNECTED, 0, endpoint, "camera is disabled")

        with self._lock:
            if self._shut_down:
                return ConnectionResult(camera_id, ConnectionStatus.CANCELLED, SessionState.CLOSED, 0, endpoint, "manager is shut down")
            existing = self._sessions.get(camera_id)
            if existing is not None and existing.state in _ACTIVE_STATES and not existing.reusable:
                return ConnectionResult(camera_id, ConnectionStatus.ALREADY_ACTIVE, existing.state, 0, endpoint, "connection already active")
            session = _Session(camera_id, endpoint, SessionState.CONNECTING, threading.Event())
            self._sessions[camera_id] = session

        try:
            return self._run(session)
        except Exception as exc:  # defensive: unexpected errors must not leak detail or leave a session open
            log.error("Unexpected error in connection attempt for %s: %s", camera_id, type(exc).__name__)
            return self._finish(session, ConnectionStatus.ERROR, 0, "internal error")

    def cancel(self, camera_id: str) -> bool:
        """Cancel a pending attempt. Interrupts any backoff wait. Returns True if an attempt was active."""
        with self._lock:
            session = self._sessions.get(camera_id)
            if session is None or session.state not in (SessionState.CONNECTING, SessionState.TCP_REACHABLE, SessionState.AUTHENTICATED):
                return False
            session.cancel.set()
            return True

    def disconnect(self, camera_id: str) -> bool:
        """Cancel any pending attempt and close an operational session. Returns True if anything was closed or cancelled."""
        with self._lock:
            session = self._sessions.get(camera_id)
            if session is None or session.state in (SessionState.DISCONNECTED, SessionState.CLOSED, SessionState.FAILED):
                return False
            session.cancel.set()
            handle, session.handle = session.handle, None
            session.state = SessionState.CLOSED
        self._close_handle(handle)
        log.info("camera=%s disconnected", camera_id)
        return True

    def shutdown(self) -> None:
        """Cancel every attempt, close every session, and refuse new attempts. Idempotent."""
        with self._lock:
            self._shut_down = True
            handles = []
            for session in self._sessions.values():
                session.cancel.set()
                if session.handle is not None:
                    handles.append(session.handle)
                    session.handle = None
                if session.state in _ACTIVE_STATES:
                    session.state = SessionState.CLOSED
        for handle in handles:
            self._close_handle(handle)
        log.info("connection manager shut down; %d session(s) closed", len(handles))

    # ------------------------------------------------------------------ attempt logic
    def _run(self, session: _Session) -> ConnectionResult:
        camera_id = session.camera_id
        policy = self._policy
        deadline = self._monotonic() + policy.operation_timeout_seconds

        def remaining() -> float:
            return max(0.0, deadline - self._monotonic())

        def budget_for(stage_timeout: float) -> float:
            return max(0.1, min(stage_timeout, remaining()))

        # Stage 0: destination and credential, before any contact.
        error = self._check_destination(session)
        if error is not None:
            return self._finish(session, error, 0, "destination not approved")
        camera = self._registry.get(camera_id)
        try:
            credential = self._credentials.get(camera.credential_ref)
        except CredentialUnavailable:
            return self._finish(session, ConnectionStatus.CREDENTIAL_UNAVAILABLE, 0, "credential unavailable")

        # Stage 1: TCP reachability, bounded retries with backoff. Only connectivity failures are retried.
        delays = backoff_schedule(policy.max_attempts, policy.backoff_base_seconds, policy.backoff_max_seconds)
        attempts = 0
        last_stage = Stage.UNREACHABLE
        tcp_ok = False
        for index in range(policy.max_attempts):
            if session.cancel.is_set():
                return self._finish(session, ConnectionStatus.CANCELLED, attempts, "cancelled")
            if remaining() <= 0:
                return self._finish(session, ConnectionStatus.TIMEOUT, attempts, "operation budget exhausted")
            error = self._check_destination(session)
            if error is not None:
                return self._finish(session, error, attempts, "destination changed during attempt")
            attempts = index + 1
            address = ipaddress.ip_address(camera.ip)
            outcome = self._call(self._transport.tcp_check, address, camera.port, budget_for(policy.connect_timeout_seconds))
            last_stage = outcome.stage
            if outcome.stage is Stage.OK:
                tcp_ok = True
                break
            if index < len(delays):
                delay = min(delays[index], remaining())
                log.warning("camera=%s attempt=%d stage=tcp result=%s retry_in=%.2fs", camera_id, attempts, outcome.stage.value, delay)
                if self._wait(delay, session.cancel):
                    return self._finish(session, ConnectionStatus.CANCELLED, attempts, "cancelled during backoff")
        if not tcp_ok:
            status = {
                Stage.TIMEOUT: ConnectionStatus.TIMEOUT,
                Stage.UNREACHABLE: ConnectionStatus.UNREACHABLE,
            }.get(last_stage, ConnectionStatus.ERROR)
            return self._finish(session, status, attempts, f"tcp stage failed after {attempts} attempt(s)")
        self._set_state(session, SessionState.TCP_REACHABLE)

        # Stage 2: RTSP authentication. Never retried.
        blocked = self._guard(session, remaining)
        if blocked is not None:
            return self._finish(session, blocked, attempts, "attempt stopped before authentication")
        auth = self._call(
            self._transport.rtsp_authenticate,
            ipaddress.ip_address(camera.ip),
            camera.port,
            camera.stream_path,
            budget_for(policy.connect_timeout_seconds),
            credential,
        )
        if auth.stage is Stage.AUTH_FAILED:
            return self._finish(session, ConnectionStatus.AUTH_FAILED, attempts, "authentication failed")
        if auth.stage is Stage.UNSUPPORTED:
            return self._finish(session, ConnectionStatus.TCP_REACHABLE_ONLY, attempts, "TCP reachable; RTSP authentication not implemented by this transport")
        if auth.stage is not Stage.OK:
            return self._finish(session, ConnectionStatus.TIMEOUT if auth.stage is Stage.TIMEOUT else ConnectionStatus.ERROR, attempts, "authentication stage failed")
        if not self._store_handle(session, auth.handle):
            return self._finish(session, ConnectionStatus.CANCELLED, attempts, "cancelled after authentication")
        self._set_state(session, SessionState.AUTHENTICATED)

        # Stage 3: stream verification. Only this stage makes a camera operational.
        blocked = self._guard(session, remaining)
        if blocked is not None:
            return self._finish(session, blocked, attempts, "attempt stopped before stream verification")
        verified = self._call(self._transport.verify_stream, auth.handle, budget_for(policy.connect_timeout_seconds))
        if verified.stage is Stage.RTSP_CAPABLE:
            return self._finish(session, ConnectionStatus.RTSP_CAPABLE, attempts, "RTSP answered and SDP advertises video; media not verified")
        if verified.stage is Stage.AUTH_FAILED:  # credentials refused while setting up the stream: final, never retried
            return self._finish(session, ConnectionStatus.AUTH_FAILED, attempts, "authentication failed while setting up the stream")
        if verified.stage is not Stage.OK:
            return self._finish(session, ConnectionStatus.STREAM_UNAVAILABLE, attempts, "authenticated but stream not verified")
        # Final transition is checked under the lock: a disconnect during verification must win.
        release = None
        with self._lock:
            still_live = not session.cancel.is_set() and session.state is not SessionState.CLOSED and not self._shut_down
            if still_live:
                session.state = SessionState.OPERATIONAL
                if getattr(self._transport, "probe_only", False):
                    session.reusable = True
                    release, session.handle = session.handle, None
        if not still_live:
            return self._finish(session, ConnectionStatus.CANCELLED, attempts, "cancelled during stream verification")
        self._close_handle(release)  # idempotent; the probe already closed its connection
        log.info("camera=%s endpoint=%s status=operational attempts=%d", camera_id, session.endpoint, attempts)
        return ConnectionResult(camera_id, ConnectionStatus.OPERATIONAL, SessionState.OPERATIONAL, attempts, session.endpoint, "stream verified")

    # ------------------------------------------------------------------ helpers
    def _guard(self, session: _Session, remaining: Callable[[], float]) -> ConnectionStatus | None:
        """Checks run before every stage: cancellation, operation budget, then destination."""
        if session.cancel.is_set():
            return ConnectionStatus.CANCELLED
        if remaining() <= 0:
            return ConnectionStatus.TIMEOUT
        return self._check_destination(session)

    def _check_destination(self, session: _Session) -> ConnectionStatus | None:
        """Re-validate the camera's destination and return a failure status if it no longer holds."""
        try:
            camera = self._registry.get(session.camera_id)
        except RegistryError:
            return ConnectionStatus.UNAUTHORIZED  # camera removed during attempt
        if camera.endpoint() != session.endpoint:
            log.error("camera=%s destination changed during attempt; aborting", session.camera_id)
            return ConnectionStatus.UNAUTHORIZED
        if not camera.enabled:
            return ConnectionStatus.CANCELLED
        try:
            validate_ip_destination(camera.ip, self._policy.allowed_networks)
        except (DestinationError, RegistryError):
            log.error("camera=%s destination not approved; refusing contact", session.camera_id)
            return ConnectionStatus.UNAUTHORIZED
        return None

    def _call(self, fn: Callable[..., StageOutcome], *args: object) -> StageOutcome:
        try:
            outcome = fn(*args)
        except Exception as exc:
            log.error("transport error during %s: %s", getattr(fn, "__name__", "stage"), type(exc).__name__)
            return StageOutcome(Stage.ERROR)
        return outcome if isinstance(outcome, StageOutcome) else StageOutcome(Stage.ERROR)

    def _set_state(self, session: _Session, state: SessionState) -> None:
        with self._lock:
            if session.state not in (SessionState.CLOSED,):
                session.state = state

    def _store_handle(self, session: _Session, handle: object | None) -> bool:
        """Keep the handle so disconnect/shutdown can close it. Refuse if the session was closed meanwhile."""
        with self._lock:
            if session.cancel.is_set() or session.state is SessionState.CLOSED or self._shut_down:
                close_now = True
            else:
                session.handle = handle
                close_now = False
        if close_now and handle is not None:
            self._close_handle(handle)
            return False
        return True

    def _close_handle(self, handle: object | None) -> None:
        if handle is None:
            return
        try:
            self._transport.close(handle)
        except Exception as exc:
            log.error("error while closing transport handle: %s", type(exc).__name__)

    def _finish(self, session: _Session, status: ConnectionStatus, attempts: int, detail: str) -> ConnectionResult:
        """Record the final state and release any handle that is not operational."""
        if status is ConnectionStatus.OPERATIONAL:
            final = SessionState.OPERATIONAL
        elif status is ConnectionStatus.CANCELLED:
            final = SessionState.CLOSED
        elif status is ConnectionStatus.RTSP_CAPABLE:
            final = SessionState.RTSP_CAPABLE
        else:
            final = SessionState.FAILED
        handle_to_close = None
        with self._lock:
            if final is not SessionState.OPERATIONAL:
                handle_to_close, session.handle = session.handle, None
            if session.state is not SessionState.CLOSED or final is SessionState.CLOSED:
                session.state = final
        self._close_handle(handle_to_close)
        if status is not ConnectionStatus.OPERATIONAL:
            log.info("camera=%s endpoint=%s status=%s attempts=%d", session.camera_id, session.endpoint, status.value, attempts)
        return ConnectionResult(session.camera_id, status, final, attempts, session.endpoint, detail)
