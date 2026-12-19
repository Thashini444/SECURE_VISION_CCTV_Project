"""Integrated runtime: builds and runs the controller from validated configuration.

Scope (DECISION_LOG D-038, D-044 to D-047): loopback API and optional loopback UI; the default transport is
TCP reachability only. With ``[cameras] transport = "rtsp"`` an OPTIONS/DESCRIBE probe is added (opt-in Basic
auth, no Digest) and a camera can be ``rtsp_capable`` (SDP advertises video). With ``rtsp_verify_media = true`` the
probe also runs SETUP/PLAY/TEARDOWN (RTP interleaved on the same TCP connection) and a camera becomes OPERATIONAL
only after one structurally valid video frame is received (frames are not decoded or kept). All of this is
verified against the fake camera only; never run against real hardware. No ONVIF, no notifications, no internet,
no router or firewall changes.

Fail closed: invalid config, a non-loopback bind, a missing or corrupt database, a missing DPAPI key, a broken
event chain, a bad registry or an unavailable credential provider each stop startup before anything is served.

Startup order: refuse non-loopback -> single-instance claim -> database -> integrity key -> event store and
chain verification -> registry -> credentials -> transport -> connection manager -> health monitor (restore) ->
token service -> API -> monitor service. Any failure unwinds what was already started, in reverse order.
Shutdown order: API -> monitor service (cancels in-flight attempts) -> database -> state file.

Single instance and stop: ``runtime.json`` is created exclusively in the state directory and holds the pid and
API address. ``stop`` writes ``stop.request``; the running process polls for it. Both files can be written by any
process running as the same user, which is the same trust as sending the process a signal.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import tempfile
import threading
import time
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .api import ApiApp, ApiServer, UnconfiguredAuthProvider
from .auth import TokenService
from .cameras import CameraRegistry, RegistryError, utc_now
from .config import AppConfig
from .connection import CameraConnectionManager, Transport, TcpReachabilityTransport
from .rtsp import RtspTransport
from .credentials import CredentialProvider, CredentialUnavailable, build_provider
from .datasource import ControllerDataSource
from .db import Database, DatabaseError
from .eventdb import EventIntegrityError, LifecycleLog, SqliteEventStore
from .health import CameraHealthMonitor, HealthMonitorService
from .healthdb import HealthStoreError, SqliteHealthStore
from .keystore import IntegrityKeyError, load_key
from .paths import PathSafetyError, ensure_private_dir, resolve_within
from .sessions import SessionStore
from .ui import UiApp, UiError, UiServer

log = logging.getLogger("securevision.runtime")

STATE_FILE = "runtime.json"
STOP_FILE = "stop.request"


class RuntimeFailure(RuntimeError):
    """The runtime refused to start or failed while starting. The message is safe to print."""


@dataclass(frozen=True)
class RuntimeStatus:
    state: str  # "running", "stale" or "stopped"
    pid: int | None = None
    started_utc: str | None = None
    api_host: str | None = None
    api_port: int | None = None
    phase: str | None = None
    ui_port: int | None = None


# ---------------------------------------------------------------------- process helpers
def pid_alive(pid: int) -> bool:
    if not isinstance(pid, int) or pid <= 0:
        return False
    if os.name == "nt":
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return False
            return code.value == 259  # STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def read_status(state_dir: Path, alive: Callable[[int], bool] = pid_alive) -> RuntimeStatus:
    path = Path(state_dir) / STATE_FILE
    if not path.is_file():
        return RuntimeStatus("stopped")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        pid = int(data["pid"])
    except (OSError, ValueError, KeyError, TypeError):
        return RuntimeStatus("stale")
    state = "running" if alive(pid) else "stale"
    return RuntimeStatus(state, pid, data.get("started_utc"), data.get("api_host"), data.get("api_port"), data.get("phase"), data.get("ui_port"))


def request_stop(state_dir: Path) -> None:
    state_dir = ensure_private_dir(Path(state_dir))
    (state_dir / STOP_FILE).write_text(utc_now(), encoding="utf-8")


def _write_state(path: Path, payload: dict[str, object]) -> None:
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".state_", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


# ---------------------------------------------------------------------- runtime
class Runtime:
    def __init__(
        self,
        config: AppConfig,
        project_root: Path,
        *,
        credentials: CredentialProvider | None = None,
        transport: Transport | None = None,
        integrity_key: bytes | None = None,
        pid: int | None = None,
        alive: Callable[[int], bool] = pid_alive,
    ) -> None:
        self._config = config
        self._root = Path(project_root)
        self._credentials = credentials
        self._transport = transport
        self._integrity_key = integrity_key
        self._pid = os.getpid() if pid is None else pid
        self._alive = alive
        self._stack: ExitStack | None = None
        self._started = False
        self._state_path: Path | None = None
        self._started_utc = ""
        self._stale_replaced = False
        self._lifecycle: LifecycleLog | None = None
        self._api: ApiServer | None = None
        self._ui: UiServer | None = None
        self._verification: dict[str, object] = {}
        self.events: SqliteEventStore | None = None
        self.tokens: TokenService | None = None
        self.monitor: CameraHealthMonitor | None = None

    # ------------------------------------------------------------------ public
    @property
    def api_address(self) -> tuple[str, int]:
        if self._api is None:
            raise RuntimeFailure("The runtime is not running.")
        return self._api.address

    @property
    def ui_address(self) -> tuple[str, int] | None:
        return None if self._ui is None else self._ui.address

    def start(self) -> None:
        if self._started:
            raise RuntimeFailure("The runtime is already started.")
        stack = ExitStack()
        try:
            self._build(stack)
        except BaseException as exc:
            stack.close()  # unwind in reverse order
            self._api = None
            self._ui = None
            if isinstance(exc, RuntimeFailure):
                raise
            if isinstance(exc, (DatabaseError, EventIntegrityError, IntegrityKeyError, HealthStoreError, RegistryError,
                                CredentialUnavailable, PathSafetyError, UiError, OSError)):
                raise RuntimeFailure(f"Startup refused: {exc}") from None
            raise
        self._stack = stack
        self._started = True

    def stop(self) -> None:
        if not self._started or self._stack is None:
            return
        self._started = False
        stack, self._stack = self._stack, None
        try:
            stack.close()
        finally:
            self._api = None
            self._ui = None

    def run_until_stopped(self, stop_event: threading.Event, poll_seconds: float = 0.5) -> str:
        """Block until ``stop_event`` is set or a stop request file appears. Returns the reason."""
        stop_file = self._state_dir() / STOP_FILE
        while not stop_event.wait(poll_seconds):
            if stop_file.exists():
                return "stop request"
        return "signal"

    # ------------------------------------------------------------------ build
    def _state_dir(self) -> Path:
        return resolve_within(self._root, self._config.runtime.state_dir)

    def _build(self, stack: ExitStack) -> None:
        cfg = self._config
        host = cfg.server.listen_host
        try:
            loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            loopback = False
        if cfg.server.allow_lan_bind or not loopback:
            raise RuntimeFailure("The runtime serves the API on loopback only; non-loopback binds are refused.")
        if cfg.notifications.enabled:
            raise RuntimeFailure("Notifications are not available in this phase; refusing to start with them enabled.")

        state_dir = ensure_private_dir(self._state_dir())
        db_path = resolve_within(self._root, cfg.database.path)
        key_path = resolve_within(self._root, cfg.database.hmac_key_path)
        registry_path = resolve_within(self._root, cfg.cameras.registry_path)

        self._claim_instance(state_dir, stack)

        db = Database(db_path)  # missing, corrupt, foreign or newer database -> DatabaseError -> refused
        stack.callback(db.close)
        key = None
        if cfg.database.event_integrity == "hmac":
            key = self._integrity_key if self._integrity_key is not None else load_key(key_path)
        events = SqliteEventStore(db, cfg.database.event_integrity, key)
        verdict = events.verify()
        if not verdict.ok:
            raise RuntimeFailure(f"Event chain verification failed ({verdict.detail}); refusing to start. Run 'events verify'.")
        self.events = events
        self._lifecycle = LifecycleLog(db)
        self._verification = {"ok": True, "checked": verdict.checked, "mode": verdict.mode, "verified_utc": utc_now()}
        started_mono = time.monotonic()

        registry = CameraRegistry.load(registry_path, cfg.cameras.allowed_networks)
        credentials = self._credentials
        if credentials is None:
            credentials = build_provider(cfg.cameras.credential_provider, resolve_within(self._root, registry_path.parent / "credentials"))
        transport = self._transport
        if transport is None:
            if cfg.cameras.transport == "rtsp":
                transport = RtspTransport(allow_basic_auth=cfg.cameras.rtsp_allow_basic_auth, verify_media=cfg.cameras.rtsp_verify_media)
            else:
                transport = TcpReachabilityTransport()
        manager = CameraConnectionManager(registry, cfg.cameras, credentials, transport)
        stack.callback(manager.shutdown)

        monitor = CameraHealthMonitor(registry, manager, events, cfg.health, state_store=SqliteHealthStore(db))
        restored = monitor.restore()
        self.monitor = monitor

        tokens = TokenService(db, cfg.auth, events.append)
        self.tokens = tokens
        data = ControllerDataSource(registry, monitor, events)
        try:
            api = ApiServer(host, cfg.server.listen_port, tokens, data)
        except OSError:
            raise RuntimeFailure("The API could not bind its loopback port (already in use?).") from None
        service = HealthMonitorService(monitor, cfg.health.poll_interval_seconds, shutdown_hook=manager.shutdown)

        api.start()
        stack.callback(api.stop)
        service.start()
        stack.callback(service.stop)
        self._api = api

        ui_port = 0
        if cfg.ui.enabled:
            lifecycle = self._lifecycle

            def status() -> dict[str, object]:
                counts: dict[str, int] = {}
                for camera in registry.list():
                    counts[camera.health] = counts.get(camera.health, 0) + 1
                return {
                    "runtime": {"started_utc": self._started_utc, "uptime_seconds": int(time.monotonic() - started_mono)},
                    "cameras": {"total": len(registry), "by_health": counts, "operational": counts.get("online", 0)},
                    "events": {"count": events.count(), "chain_mode": events.mode, "last_verification": dict(self._verification)},
                    "transport": ("rtsp_media_verification" if cfg.cameras.rtsp_verify_media else "rtsp_options_describe")
                    if cfg.cameras.transport == "rtsp" else "tcp_reachability_only",
                    "authentication": "token_over_loopback_http_no_tls",
                }

            sessions = SessionStore(cfg.ui.session_idle_minutes * 60, cfg.ui.session_absolute_hours * 3600, cfg.ui.max_sessions)
            ui_app = UiApp(tokens, sessions, ApiApp(UnconfiguredAuthProvider(), data), status,
                           cookie_max_age=cfg.ui.session_absolute_hours * 3600,
                           audit=lambda kind, subject, detail: lifecycle.append(kind, subject, detail))
            try:
                ui = UiServer(host, cfg.ui.listen_port, ui_app)
            except OSError:
                raise RuntimeFailure("The UI could not bind its loopback port (already in use?).") from None
            ui.start()
            stack.callback(ui.stop)
            self._ui = ui
            ui_port = ui.address[1]

        bound_host, bound_port = api.address
        self._write_phase(state_dir, "running", bound_host, bound_port, ui_port)
        self._lifecycle.append("runtime_started", "controller", f"pid={self._pid} api={bound_host}:{bound_port} ui={ui_port or 'off'} cameras={len(registry)} restored={restored}")
        stack.callback(self._record_stopped)
        log.info("Runtime started: API on %s:%s, UI %s, %d camera(s), TCP reachability only.", bound_host, bound_port,
                 ui_port or "off", len(registry))

    def _record_stopped(self) -> None:
        # Runs first on unwind (registered last) while the database is still open.
        try:
            if self._lifecycle is not None:
                self._lifecycle.append("runtime_stopped", "controller", f"pid={self._pid}")
        except Exception:
            log.error("The shutdown record could not be written.")

    # ------------------------------------------------------------------ single instance
    def _claim_instance(self, state_dir: Path, stack: ExitStack) -> None:
        path = state_dir / STATE_FILE
        stale = False
        for _ in range(2):
            try:
                fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            except FileExistsError:
                status = read_status(state_dir, self._alive)
                if status.state == "running" and status.pid != self._pid:
                    raise RuntimeFailure(f"Another SecureVision runtime is already running (pid {status.pid}).") from None
                log.warning("Replacing a stale runtime state file.")
                stale = True
                path.unlink(missing_ok=True)
                continue
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump({"pid": self._pid, "started_utc": utc_now(), "phase": "starting"}, handle)
            break
        else:
            raise RuntimeFailure("Could not claim the runtime state file.")
        self._state_path = path
        self._started_utc = utc_now()
        (state_dir / STOP_FILE).unlink(missing_ok=True)  # a leftover request from an earlier run must not stop this one
        stack.callback(self._release_instance, state_dir)
        self._stale_replaced = stale

    def _write_phase(self, state_dir: Path, phase: str, host: str, port: int, ui_port: int = 0) -> None:
        _write_state(state_dir / STATE_FILE, {"pid": self._pid, "started_utc": self._started_utc, "phase": phase,
                                              "api_host": host, "api_port": port, "ui_port": ui_port})
        if self._stale_replaced and self._lifecycle is not None:
            self._lifecycle.append("stale_runtime_replaced", "controller", "previous runtime.json was stale")

    def _release_instance(self, state_dir: Path) -> None:
        (state_dir / STATE_FILE).unlink(missing_ok=True)
        (state_dir / STOP_FILE).unlink(missing_ok=True)
