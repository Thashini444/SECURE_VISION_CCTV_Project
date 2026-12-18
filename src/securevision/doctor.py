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


def run_checks(config_path: Path, project_root: Path) -> list[CheckResult]:
    results = [_check_python(), _check_platform()]
    cfg_result, config = _check_config(config_path)
    results.append(cfg_result)
    if config is not None:
        results.append(_check_bind(config))
        results.append(_check_cloud_disabled(config))
        results.append(_check_writable("recordings_dir", project_root, config.storage.recordings_dir))
        results.append(_check_writable("logs_dir", project_root, config.storage.logs_dir))
    return results


def format_report(results: list[CheckResult]) -> str:
    lines = [f"[{'PASS' if r.passed else 'FAIL'}] {r.name}: {r.detail}" for r in results]
    failed = sum(1 for r in results if not r.passed)
    lines.append(f"\n{len(results) - failed}/{len(results)} checks passed.")
    return "\n".join(lines)
