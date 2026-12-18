"""API token authentication backed by SQLite.

Design (DECISION_LOG D-037):
  * A token is ``svt_<12 hex token id>_<url-safe random secret>`` (256-bit secret). The raw token is
    returned once by ``create`` and is never stored, logged or placed in an event.
  * Only SHA-256(token) and metadata are stored. A random 256-bit secret does not need a slow KDF.
  * Scopes are read-only (``cameras:read``, ``health:read``, ``events:read``).
  * Expiry and revocation are enforced on every request.
  * Failures are counted PER TOKEN ID. After ``max_failures`` within ``failure_window_seconds`` that token id is
    refused for ``cooldown_seconds`` (even with the right secret). There is no IP lockout: every client is loopback.
  * Malformed or unknown tokens cannot be attributed to a token id; they are audited at a bounded rate and
    never create per-attacker state.
  * Cooldown state is in memory and resets on restart. Any DB error denies the request (fail closed).

This is not production authentication: there is no TLS or local IPC, any local process can reach the loopback
port, and token issuance is an owner-run CLI step (SECURITY_REVIEW_PHASE02 C-01, C-02, C-06).
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Callable

from .api import Principal
from .config import AuthConfig
from .db import Database, DatabaseError
from .eventdb import LifecycleLog
from .events import Category, Classification, SecurityEvent, Severity, Source, new_event

log = logging.getLogger("securevision.auth")

ALLOWED_SCOPES = frozenset({"cameras:read", "health:read", "events:read", "status:read"})
TOKEN_PREFIX = "svt_"
_TOKEN_RE = re.compile(r"^svt_([0-9a-f]{12})_[A-Za-z0-9_-]{16,100}$")
_TOKEN_ID_RE = re.compile(r"^[0-9a-f]{12}$")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_MAX_TOKEN_LENGTH = 128
_UNKNOWN_AUDIT_INTERVAL = 60.0
_LAST_USED_INTERVAL = timedelta(seconds=60)
_DUMMY_HASH = hashlib.sha256(b"securevision-dummy").hexdigest()


class AuthError(ValueError):
    """Invalid token administration request."""


@dataclass(frozen=True)
class CreatedToken:
    token_id: str
    name: str
    scopes: tuple[str, ...]
    expires_utc: str
    token: str = field(repr=False)  # shown once; never log or persist


def _iso(moment: datetime) -> str:
    return moment.replace(microsecond=0).isoformat()


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class TokenService:
    """Implements ``api.AuthProvider`` and token administration."""

    def __init__(
        self,
        db: Database,
        policy: AuthConfig,
        event_sink: Callable[[SecurityEvent], None] | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._db = db
        self._policy = policy
        self._sink = event_sink
        self._clock = clock
        self._monotonic = monotonic
        self._lifecycle = LifecycleLog(db, lambda: _iso(self._clock()))
        self._lock = threading.Lock()
        self._failures: dict[str, deque[float]] = {}
        self._cooldown: dict[str, float] = {}
        self._unknown_last_audit: float | None = None
        self._unknown_suppressed = 0

    # ------------------------------------------------------------------ administration
    def create(self, name: str, scopes: tuple[str, ...] | list[str] | None = None, lifetime_days: int | None = None) -> CreatedToken:
        if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
            raise AuthError("Token name must be 1-64 characters: letters, digits, '.', '_' or '-'.")
        chosen = tuple(sorted(set(scopes if scopes else ALLOWED_SCOPES)))
        if not set(chosen) <= ALLOWED_SCOPES:
            raise AuthError("Unknown scope requested.")
        days = self._policy.token_lifetime_days if lifetime_days is None else lifetime_days
        if isinstance(days, bool) or not isinstance(days, int) or not (1 <= days <= 365):
            raise AuthError("Token lifetime must be 1-365 days.")
        now = self._clock()
        expires = _iso(now + timedelta(days=days))
        for _ in range(3):
            token_id = secrets.token_hex(6)
            token = f"{TOKEN_PREFIX}{token_id}_{secrets.token_urlsafe(32)}"
            try:
                self._db.execute(
                    "INSERT INTO auth_tokens(token_id, name, token_hash, scopes, created_utc, expires_utc) VALUES (?, ?, ?, ?, ?, ?)",
                    (token_id, name, _hash(token), ",".join(chosen), _iso(now), expires),
                )
            except DatabaseError:
                if self._db.query("SELECT 1 FROM auth_tokens WHERE token_id = ?", (token_id,)):
                    continue  # id collision: draw again
                raise
            self._lifecycle.append("token_created", token_id, f"name={name} expires={expires}")
            return CreatedToken(token_id, name, chosen, expires, token)
        raise AuthError("Could not allocate a unique token id.")

    def list_tokens(self) -> list[dict[str, object]]:
        now = self._clock()
        out = []
        for token_id, name, scopes, created, expires, revoked, last_used in self._db.query(
            "SELECT token_id, name, scopes, created_utc, expires_utc, revoked_utc, last_used_utc FROM auth_tokens ORDER BY created_utc, token_id"
        ):
            if revoked:
                status = "revoked"
            elif datetime.fromisoformat(expires) <= now:
                status = "expired"
            else:
                status = "active"
            out.append({"token_id": token_id, "name": name, "scopes": scopes.split(","), "created_utc": created,
                        "expires_utc": expires, "revoked_utc": revoked, "last_used_utc": last_used, "status": status})
        return out

    def revoke(self, token_id: str) -> bool:
        if not isinstance(token_id, str) or not _TOKEN_ID_RE.fullmatch(token_id):
            raise AuthError("Invalid token id.")
        changed = self._db.execute(
            "UPDATE auth_tokens SET revoked_utc = ? WHERE token_id = ? AND revoked_utc IS NULL", (_iso(self._clock()), token_id)
        )
        if changed:
            self._lifecycle.append("token_revoked", token_id, "")
        return bool(changed)

    def active_count(self) -> int:
        return sum(1 for t in self.list_tokens() if t["status"] == "active")

    # ------------------------------------------------------------------ AuthProvider
    def authenticate(self, token: str) -> Principal | None:
        try:
            return self._authenticate(token)
        except Exception:  # fail closed: any backend problem is a denial
            log.error("Authentication backend failure; request denied.")
            return None

    def authenticate_with_id(self, token: str) -> tuple[str, Principal] | None:
        """Like ``authenticate`` but also returns the token id (used to bind and re-check UI sessions)."""
        try:
            return self._authenticate_full(token)
        except Exception:
            log.error("Authentication backend failure; request denied.")
            return None

    def lookup_active(self, token_id: str) -> Principal | None:
        """Principal for a token id if that token is still active (not revoked, not expired). No secret involved.

        Used on every UI request so that revocation and expiry end sessions immediately. Fails closed.
        """
        try:
            if not isinstance(token_id, str) or not _TOKEN_ID_RE.fullmatch(token_id):
                return None
            rows = self._db.query("SELECT name, scopes, expires_utc, revoked_utc FROM auth_tokens WHERE token_id = ?", (token_id,))
            if not rows:
                return None
            name, scopes, expires, revoked = rows[0]
            if revoked or datetime.fromisoformat(expires) <= self._clock():
                return None
            return Principal(name=name, scopes=frozenset(scopes.split(",")))
        except Exception:
            log.error("Token lookup failure; session denied.")
            return None

    def _authenticate(self, token: str) -> Principal | None:
        result = self._authenticate_full(token)
        return None if result is None else result[1]

    def _authenticate_full(self, token: str) -> tuple[str, Principal] | None:
        if not isinstance(token, str) or len(token) > _MAX_TOKEN_LENGTH:
            self._note_unknown("malformed")
            return None
        match = _TOKEN_RE.fullmatch(token)
        if match is None:
            self._note_unknown("malformed")
            return None
        token_id = match.group(1)
        now_m = self._monotonic()
        with self._lock:
            until = self._cooldown.get(token_id)
            if until is not None:
                if now_m < until:
                    return None  # in cooldown: refused silently, nothing counted, nothing emitted
                del self._cooldown[token_id]
                self._failures.pop(token_id, None)
        rows = self._db.query(
            "SELECT token_hash, name, scopes, expires_utc, revoked_utc, last_used_utc FROM auth_tokens WHERE token_id = ?", (token_id,)
        )
        digest = _hash(token)
        if not rows:
            hmac.compare_digest(_DUMMY_HASH, digest)  # keep the unknown-id path close in cost to a real one
            self._note_unknown("unknown_token")
            return None
        stored, name, scopes, expires, revoked, last_used = rows[0]
        if not hmac.compare_digest(stored, digest):
            self._fail(token_id, "bad_secret")
            return None
        if revoked:
            self._fail(token_id, "revoked")
            return None
        now = self._clock()
        if datetime.fromisoformat(expires) <= now:
            self._fail(token_id, "expired")
            return None
        with self._lock:
            self._failures.pop(token_id, None)
        if last_used is None or now - datetime.fromisoformat(last_used) >= _LAST_USED_INTERVAL:
            try:
                self._db.execute("UPDATE auth_tokens SET last_used_utc = ? WHERE token_id = ?", (_iso(now), token_id))
            except DatabaseError:
                log.error("Token last-used time could not be recorded.")
        return token_id, Principal(name=name, scopes=frozenset(scopes.split(",")))

    # ------------------------------------------------------------------ failures and audit
    def _fail(self, token_id: str, reason: str) -> None:
        now_m = self._monotonic()
        with self._lock:
            window = self._failures.setdefault(token_id, deque())
            while window and now_m - window[0] > self._policy.failure_window_seconds:
                window.popleft()
            window.append(now_m)
            cooling = len(window) >= self._policy.max_failures
            if cooling:
                self._cooldown[token_id] = now_m + self._policy.cooldown_seconds
                self._failures.pop(token_id, None)
            count = len(window)
        evidence: dict[str, object] = {"token_id": token_id, "reason": reason, "failures_in_window": count}
        if cooling:
            evidence["cooldown_seconds"] = self._policy.cooldown_seconds
        self._emit(Severity.MEDIUM if cooling else Severity.LOW, evidence)

    def _note_unknown(self, reason: str) -> None:
        now_m = self._monotonic()
        with self._lock:
            last = self._unknown_last_audit
            if last is not None and now_m - last < _UNKNOWN_AUDIT_INTERVAL:
                self._unknown_suppressed += 1
                return
            self._unknown_last_audit = now_m
            suppressed, self._unknown_suppressed = self._unknown_suppressed, 0
        self._emit(Severity.LOW, {"reason": reason, "suppressed_since_last": suppressed})

    def _emit(self, severity: Severity, evidence: dict[str, object]) -> None:
        if self._sink is None:
            return
        try:
            event = new_event(
                camera_id=None, category=Category.AUTHENTICATION, severity=severity, source=Source.API,
                classification=Classification.OBSERVATION, evidence=evidence,
                clock=lambda: _iso(self._clock()),
            )
            self._sink(event)
        except Exception:
            log.error("An authentication audit event could not be recorded.")
