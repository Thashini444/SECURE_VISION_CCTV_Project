"""Event-integrity HMAC key, protected by Windows DPAPI.

The key is 32 random bytes. Only the DPAPI-protected blob is written to disk.
  * ``create_key`` refuses to overwrite an existing file (replacing the key would orphan the chain).
  * ``load_key`` fails closed: missing file, undecryptable blob or wrong length all raise.
  * Off Windows the DPAPI functions refuse to run. Tests inject reversible stand-ins.

DPAPI binds the key to the Windows user profile. A process running as the same user can still
decrypt it; this raises the cost of silently rewriting the chain, it does not make it impossible.
"""

from __future__ import annotations

import os
import secrets
import tempfile
from pathlib import Path
from typing import Callable

from .credentials import CredentialUnavailable, _dpapi_protect, _dpapi_unprotect

KEY_BYTES = 32


class IntegrityKeyError(RuntimeError):
    """The integrity key is missing, unreadable or invalid. Callers must not proceed."""


def _default_protect(data: bytes) -> bytes:
    if os.name != "nt":
        raise IntegrityKeyError("DPAPI key protection requires Windows; refusing to run.")
    try:
        return _dpapi_protect(data)
    except CredentialUnavailable:
        raise IntegrityKeyError("The integrity key could not be protected with DPAPI.") from None


def _default_unprotect(data: bytes) -> bytes:
    if os.name != "nt":
        raise IntegrityKeyError("DPAPI key protection requires Windows; refusing to run.")
    try:
        return _dpapi_unprotect(data)
    except CredentialUnavailable:
        raise IntegrityKeyError("The integrity key could not be decrypted (wrong user, damaged or tampered file).") from None


def create_key(path: Path, protect: Callable[[bytes], bytes] = _default_protect) -> None:
    path = Path(path)
    if path.exists():
        raise IntegrityKeyError("An integrity key file already exists; refusing to overwrite it.")
    path.parent.mkdir(parents=True, exist_ok=True)
    key = secrets.token_bytes(KEY_BYTES)
    blob = protect(key)
    if not blob or key in blob:
        raise IntegrityKeyError("Key protection returned an unusable result.")
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".hmac_", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(blob)
            handle.flush()
            os.fsync(handle.fileno())
        if path.exists():  # lost a race with another creator
            raise IntegrityKeyError("An integrity key file already exists; refusing to overwrite it.")
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def load_key(path: Path, unprotect: Callable[[bytes], bytes] = _default_unprotect) -> bytes:
    path = Path(path)
    if not path.is_file():
        raise IntegrityKeyError("The event integrity key file is missing.")
    try:
        blob = path.read_bytes()
    except OSError:
        raise IntegrityKeyError("The event integrity key file could not be read.") from None
    if not blob or len(blob) > 4096:
        raise IntegrityKeyError("The event integrity key file is invalid.")
    try:
        key = unprotect(blob)
    except IntegrityKeyError:
        raise
    except Exception:
        raise IntegrityKeyError("The integrity key could not be decrypted.") from None
    if not isinstance(key, bytes) or len(key) != KEY_BYTES:
        raise IntegrityKeyError("The decrypted integrity key has an invalid length.")
    return key
