"""In-memory session store for the local UI.

  * The session id is 256 random bits. Only its SHA-256 is kept as the lookup key, so a memory dump of the
    store does not reveal usable ids.
  * Two limits, both on a monotonic clock: an idle limit that only explicit user activity extends, and an
    absolute limit that nothing extends. Background dashboard polling never extends the idle limit.
  * Each session carries a CSRF token. The store never holds the API token, only its public id.
  * The store is bounded; when it is full the least recently active session is evicted.
  * It lives in process memory only: restarting the runtime ends every session.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Callable

SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")


@dataclass
class Session:
    token_id: str
    principal: str
    csrf_token: str
    created: float
    last_active: float

    def check_csrf(self, presented: str | None) -> bool:
        return isinstance(presented, str) and hmac.compare_digest(self.csrf_token, presented)


@dataclass(frozen=True)
class SessionView:
    token_id: str
    principal: str
    csrf_token: str
    idle_remaining: float
    absolute_remaining: float


def _key(session_id: str) -> str:
    return hashlib.sha256(session_id.encode("ascii")).hexdigest()


class SessionStore:
    def __init__(
        self,
        idle_seconds: float,
        absolute_seconds: float,
        max_sessions: int = 8,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        if not (0 < idle_seconds <= absolute_seconds):
            raise ValueError("idle_seconds must be positive and not exceed absolute_seconds.")
        if not (1 <= max_sessions <= 64):
            raise ValueError("max_sessions must be between 1 and 64.")
        self._idle = float(idle_seconds)
        self._absolute = float(absolute_seconds)
        self._max = max_sessions
        self._mono = monotonic
        self._sessions: dict[str, Session] = {}
        self._lock = threading.Lock()

    def __len__(self) -> int:
        with self._lock:
            self._purge(self._mono())
            return len(self._sessions)

    def create(self, token_id: str, principal: str) -> tuple[str, SessionView]:
        """Return (raw session id, view). The raw id is for the cookie only and is not stored."""
        now = self._mono()
        session_id = secrets.token_urlsafe(32)
        session = Session(token_id, principal, secrets.token_urlsafe(32), now, now)
        with self._lock:
            self._purge(now)
            while len(self._sessions) >= self._max:
                oldest = min(self._sessions, key=lambda k: self._sessions[k].last_active)
                del self._sessions[oldest]
            self._sessions[_key(session_id)] = session
        return session_id, self._view(session, now)

    def get(self, session_id: str | None, touch: bool = False) -> tuple[Session, SessionView] | None:
        """Look up a live session. ``touch`` records user activity (extends the idle limit)."""
        if not isinstance(session_id, str) or not SESSION_ID_RE.fullmatch(session_id):
            return None
        now = self._mono()
        key = _key(session_id)
        with self._lock:
            session = self._sessions.get(key)
            if session is None:
                return None
            if self._expired(session, now):
                del self._sessions[key]
                return None
            if touch:
                session.last_active = now
            return session, self._view(session, now)

    def destroy(self, session_id: str | None) -> bool:
        if not isinstance(session_id, str) or not SESSION_ID_RE.fullmatch(session_id):
            return False
        with self._lock:
            return self._sessions.pop(_key(session_id), None) is not None

    def destroy_for_token(self, token_id: str) -> int:
        with self._lock:
            doomed = [k for k, s in self._sessions.items() if s.token_id == token_id]
            for k in doomed:
                del self._sessions[k]
            return len(doomed)

    def clear(self) -> None:
        with self._lock:
            self._sessions.clear()

    # ------------------------------------------------------------------ internals
    def _expired(self, session: Session, now: float) -> bool:
        return now - session.last_active >= self._idle or now - session.created >= self._absolute

    def _purge(self, now: float) -> None:
        for key in [k for k, s in self._sessions.items() if self._expired(s, now)]:
            del self._sessions[key]

    def _view(self, session: Session, now: float) -> SessionView:
        return SessionView(
            session.token_id,
            session.principal,
            session.csrf_token,
            max(0.0, self._idle - (now - session.last_active)),
            max(0.0, self._absolute - (now - session.created)),
        )
