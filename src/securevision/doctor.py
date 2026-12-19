"""Environment and configuration self-check ("doctor").

Runs only local, read-only checks plus writability tests inside the configured
runtime directories. It never opens network connections and never touches cameras.
"""

from __future__ import annotations

import os
import platform
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .config import AppConfig, ConfigError, load_config
from .db import Database, DatabaseError
from .eventdb import EventIntegrityError, SqliteEventStore
from .keystore import IntegrityKeyError, load_key
from .runtime import read_status
from .paths import PathSafetyError, ensure_private_dir, resolve_within

MIN_PYTHON = (3, 11)


@dataclass(frozen=True)
class CheckResult:
    name: str
    passed: bool
    detail: str


def _check_python() -> CheckResult:
    current = sys.version_info[:2]
    ok = current >= MIN_PYTHON
    return CheckResult("python_version", ok, f"Python {platform.python_version()} (requires >= {MIN_PYTHON[0]}.{MIN_PYTHON[1]})")


def _check_platform() -> CheckResult:
    return CheckResult("platform", True, f"{platform.system()} {platform.release()} ({os.name})")


def _check_config(path: Path) -> tuple[CheckResult, AppConfig | None]:
    try:
        config = load_config(path)
    except ConfigError as exc:
        return CheckResult("config_valid", False, str(exc)), None
    return CheckResult("config_valid", True, f"Loaded and validated {path}"), config


def _check_bind(config: AppConfig) -> CheckResult:
    host = config.server.listen_host
    local_only = host in ("127.0.0.1", "::1")
    return CheckResult(
        "bind_address",
        True,
        f"Listen address {host}:{config.server.listen_port} "
        + ("(loopback only)" if local_only else "(private LAN, explicitly enabled)"),
    )


def _check_cloud_disabled(config: AppConfig) -> CheckResult:
    return CheckResult("cloud_storage_disabled", config.storage.cloud_storage_enabled is False, "Cloud storage of footage is disabled")


def _check_writable(name: str, project_root: Path, relative: Path) -> CheckResult:
    try:
        target = resolve_within(project_root, relative)
        ensure_private_dir(target)
        with tempfile.NamedTemporaryFile(dir=target, prefix=".write_test_", delete=True):
            pass
        return CheckResult(name, True, f"Writable: {target}")
    except (PathSafetyError, PermissionError, OSError) as exc:
        return CheckResult(name, False, f"Not usable: {exc}")


def _check_api_loopback(config: AppConfig) -> CheckResult:
    import ipaddress

    try:
        loopback = ipaddress.ip_address(config.server.listen_host).is_loopback
    except ValueError:
        loopback = False
    ok = loopback and not config.server.allow_lan_bind
    detail = "API will bind to loopback only" if ok else "Runtime would refuse to start: the API serves loopback only"
    return CheckResult("api_loopback_only", ok, detail)


def _check_ui(config: AppConfig) -> CheckResult:
    ui = config.ui
    if not ui.enabled:
        return CheckResult("ui_config", True, "UI disabled (default); nothing is served on the UI port")
    import ipaddress

    try:
        loopback = ipaddress.ip_address(config.server.listen_host).is_loopback
    except ValueError:
        loopback = False
    if not loopback or config.server.allow_lan_bind:
        return CheckResult("ui_config", False, "UI enabled but the host is not loopback; the runtime would refuse to start")
    return CheckResult("ui_config", True, f"UI enabled on {config.server.listen_host}:{ui.listen_port} (loopback, plain HTTP, no TLS); "
                       f"idle {ui.session_idle_minutes} min, absolute {ui.session_absolute_hours} h")


def _check_camera_transport(config: AppConfig) -> CheckResult:
    cams = config.cameras
    if cams.transport != "rtsp":
        return CheckResult("camera_transport", True, "TCP reachability only; the RTSP probe is disabled (default)")
    media = ("media verification ON: SETUP/PLAY/TEARDOWN, one valid H.264 frame required for operational (frames are not decoded or kept)"
             if cams.rtsp_verify_media else "media verification off: best result is rtsp_capable, never operational")
    if cams.rtsp_allow_basic_auth:
        auth = "Basic auth ENABLED (password sent Base64-encoded in clear over plain RTSP; isolated private VLAN only; Digest not implemented)"
    else:
        auth = "Basic auth off (a camera that requires credentials is reported TCP-reachable only); Digest not implemented"
    return CheckResult("camera_transport", True, f"RTSP OPTIONS/DESCRIBE probe; {media}; {auth}; "
                       f"destinations restricted to {len(cams.allowed_networks)} private network(s)")


def _check_database(config: AppConfig, project_root: Path) -> list[CheckResult]:
    """Read-only. Never creates or modifies the database or key."""
    try:
        db_path = resolve_within(project_root, config.database.path)
        key_path = resolve_within(project_root, config.database.hmac_key_path)
    except PathSafetyError as exc:
        return [CheckResult("database", False, f"Path not permitted: {exc}")]
    if not db_path.exists():
        return [CheckResult("database", True, "Not initialised yet (run 'init'); nothing to verify")]
    try:
        db = Database(db_path, readonly=True)
    except DatabaseError as exc:
        return [CheckResult("database", False, str(exc))]
    results = [CheckResult("database", True, f"Opened read-only; schema and integrity check passed: {db_path}")]
    try:
        key = None
        if config.database.event_integrity == "hmac":
            key = load_key(key_path)
        verdict = SqliteEventStore(db, config.database.event_integrity, key).verify()
        results.append(CheckResult("event_chain", verdict.ok, verdict.detail))
    except (IntegrityKeyError, EventIntegrityError) as exc:
        results.append(CheckResult("event_chain", False, str(exc)))
    finally:
        db.close()
    return results


def _check_runtime_state(config: AppConfig, project_root: Path) -> CheckResult:
    try:
        status = read_status(resolve_within(project_root, config.runtime.state_dir))
    except PathSafetyError as exc:
        return CheckResult("runtime_state", False, f"Path not permitted: {exc}")
    detail = {"running": f"Running (pid {status.pid})", "stale": "Not running; a stale state file is present (replaced on next start)",
              "stopped": "Not running"}[status.state]
    return CheckResult("runtime_state", True, detail)


def run_checks(config_path: Path, project_root: Path) -> list[CheckResult]:
    results = [_check_python(), _check_platform()]
    cfg_result, config = _check_config(config_path)
    results.append(cfg_result)
    if config is not None:
        results.append(_check_bind(config))
        results.append(_check_cloud_disabled(config))
        results.append(_check_writable("recordings_dir", project_root, config.storage.recordings_dir))
        results.append(_check_writable("logs_dir", project_root, config.storage.logs_dir))
        results.append(_check_api_loopback(config))
        results.append(_check_ui(config))
        results.append(_check_camera_transport(config))
        results.extend(_check_database(config, project_root))
        results.append(_check_runtime_state(config, project_root))
    return results


def format_report(results: list[CheckResult]) -> str:
    lines = [f"[{'PASS' if r.passed else 'FAIL'}] {r.name}: {r.detail}" for r in results]
    failed = sum(1 for r in results if not r.passed)
    lines.append(f"\n{len(results) - failed}/{len(results)} checks passed.")
    return "\n".join(lines)
