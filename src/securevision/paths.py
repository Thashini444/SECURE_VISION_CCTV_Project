"""Filesystem helpers that keep runtime data inside the project and private by default."""

from __future__ import annotations

import os
import stat
from pathlib import Path


class PathSafetyError(ValueError):
    """Raised when a path escapes its permitted root."""


def resolve_within(root: Path, candidate: Path | str) -> Path:
    """Resolve ``candidate`` relative to ``root`` and refuse anything outside ``root``.

    Symlinks are resolved before the containment check, so a link pointing outside
    the root is rejected.
    """
    root_resolved = Path(root).resolve()
    path = Path(candidate)
    target = (path if path.is_absolute() else root_resolved / path).resolve()
    try:
        target.relative_to(root_resolved)
    except ValueError as exc:
        raise PathSafetyError(f"Path {target} is outside the permitted root {root_resolved}.") from exc
    return target


def ensure_private_dir(path: Path) -> Path:
    """Create ``path`` (and parents) and restrict permissions where the OS supports it.

    On POSIX the directory is set to 0700. On Windows, NTFS ACLs must be applied by the
    installer (see docs/WINDOWS_SETUP.md); this function only verifies writability.
    """
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        path.chmod(stat.S_IRWXU)
    if not os.access(path, os.W_OK):
        raise PermissionError(f"Directory is not writable: {path}")
    return path


def write_private_file_mode(path: Path) -> None:
    """Restrict an existing file to owner read/write on POSIX (no-op marker on Windows)."""
    if os.name == "posix" and path.exists():
        path.chmod(stat.S_IRUSR | stat.S_IWUSR)
