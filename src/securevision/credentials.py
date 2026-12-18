"""Credential provider abstraction.

Design rules:
  * Callers hold credential *references* (e.g. "cam-lobby-admin"), never passwords.
  * Failure to obtain a credential is an error. There is no default, empty or fallback
    password. Callers must fail closed.
  * Passwords never appear in ``repr``/``str``, configuration, logs or command-line arguments.
  * Production uses DPAPI (Windows, per-user encryption). ``MockCredentialProvider`` exists
    only for tests and is injected in code. It cannot be selected from configuration.
  * Exceptions raised on the secret path are re-raised without chaining the underlying
    exception, so decoder messages and tracebacks cannot carry secret material.

Limitation (stated honestly): Python strings are immutable, so a password held in memory
cannot be reliably zeroed. Minimise lifetime and never store credentials on objects that
are serialised or logged.
"""

from __future__ import annotations

import json
import os
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping

from .cameras import validate_credential_ref
from .paths import PathSafetyError, ensure_private_dir, resolve_within


class CredentialUnavailable(RuntimeError):
    """A credential could not be securely retrieved. Callers must not proceed."""


@dataclass(frozen=True)
class Credential:
    username: str
    _password: str = field(repr=False, compare=False)

    @property
    def password(self) -> str:
        return self._password

    def __repr__(self) -> str:  # explicit, so no field can leak through repr
        return f"Credential(username={self.username!r}, password=***REDACTED***)"

    __str__ = __repr__


class CredentialProvider(ABC):
    name: str

    @abstractmethod
    def get(self, ref: str) -> Credential:
        """Return the credential for ``ref`` or raise CredentialUnavailable."""


class MockCredentialProvider(CredentialProvider):
    """In-memory provider for TESTS ONLY. Injected explicitly; not selectable from configuration."""

    name = "mock"

    def __init__(self, entries: Mapping[str, tuple[str, str]] | None = None) -> None:
        self._entries: dict[str, Credential] = {}
        for ref, (username, password) in (entries or {}).items():
            validate_credential_ref(ref)
            self._entries[ref] = Credential(username=username, _password=password)

    def get(self, ref: str) -> Credential:
        validate_credential_ref(ref)
        try:
            return self._entries[ref]
        except KeyError:
            raise CredentialUnavailable(f"No credential registered for reference {ref!r}.") from None


class DpapiCredentialProvider(CredentialProvider):
    """Windows DPAPI-encrypted credential store (one encrypted blob per reference).

    Encryption is bound to the Windows user profile of the service account, so a copied
    blob is unreadable on another machine or under another user.

    STATUS: implemented but NOT VERIFIED. It has not been executed on Windows. On any other
    platform the constructor fails closed.
    """

    name = "dpapi"

    def __init__(self, store_dir: Path) -> None:
        if os.name != "nt":
            raise CredentialUnavailable("DPAPI credential provider requires Windows; refusing to run.")
        self._store_dir = ensure_private_dir(Path(store_dir))

    def _blob_path(self, ref: str) -> Path:
        validate_credential_ref(ref)
        try:
            return resolve_within(self._store_dir, f"{ref}.bin")
        except PathSafetyError:
            raise CredentialUnavailable("Credential reference escapes the credential store.") from None

    def get(self, ref: str) -> Credential:
        path = self._blob_path(ref)
        if not path.is_file():
            raise CredentialUnavailable(f"No credential stored for reference {ref!r}.")
        try:
            plaintext = _dpapi_unprotect(path.read_bytes())
            payload = json.loads(plaintext.decode("utf-8"))
            username, password = payload["username"], payload["password"]
            if not isinstance(username, str) or not isinstance(password, str) or not password:
                raise ValueError("malformed credential payload")
        except Exception:
            # Fail closed. Do not chain: decoder errors may echo bytes from the plaintext.
            raise CredentialUnavailable(f"Credential {ref!r} could not be decrypted or parsed.") from None
        return Credential(username=username, _password=password)

    def store(self, ref: str, username: str, password: str) -> None:
        """Encrypt and store a credential. Intended for an operator-run provisioning step."""
        if not username or not password:
            raise CredentialUnavailable("Username and password must both be non-empty.")
        path = self._blob_path(ref)
        payload = json.dumps({"username": username, "password": password}).encode("utf-8")
        blob = _dpapi_protect(payload)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_bytes(blob)
        os.replace(tmp, path)


def _dpapi_protect(data: bytes) -> bytes:  # pragma: no cover - Windows only, unverified
    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_blob = DATA_BLOB(len(data), ctypes.cast(ctypes.create_string_buffer(data, len(data)), ctypes.POINTER(ctypes.c_char)))
    out_blob = DATA_BLOB()
    if not crypt32.CryptProtectData(ctypes.byref(in_blob), None, None, None, None, 0x1, ctypes.byref(out_blob)):
        raise CredentialUnavailable("CryptProtectData failed.")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _dpapi_unprotect(data: bytes) -> bytes:  # pragma: no cover - Windows only, unverified
    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_blob = DATA_BLOB(len(data), ctypes.cast(ctypes.create_string_buffer(data, len(data)), ctypes.POINTER(ctypes.c_char)))
    out_blob = DATA_BLOB()
    # CRYPTPROTECT_UI_FORBIDDEN (0x1): never show a UI prompt from a background service.
    if not crypt32.CryptUnprotectData(ctypes.byref(in_blob), None, None, None, None, 0x1, ctypes.byref(out_blob)):
        raise CredentialUnavailable("CryptUnprotectData failed.")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


_PRODUCTION_PROVIDERS = ("dpapi",)


def build_provider(name: str, store_dir: Path) -> CredentialProvider:
    """Build a production provider from configuration. Anything else fails closed.

    The mock provider is deliberately unreachable from this function: tests construct it
    directly and inject it into the component under test.
    """
    if name not in _PRODUCTION_PROVIDERS:
        raise CredentialUnavailable(f"Unsupported credential provider {name!r}; production accepts only 'dpapi'.")
    return DpapiCredentialProvider(store_dir)
