"""Server-side dashboard sessions.

The cookie holds a 256-bit random id; the database holds only its SHA-256, so a
leaked database cannot be replayed as a cookie. Sessions end after an idle period,
at an absolute limit, or on logout. The CSRF token is derived from the session id
(HMAC), so it is never stored and changes with every session.
"""

import hashlib
import hmac
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass

from sqlalchemy import delete

from sentinel.store.db import Database
from sentinel.store.models import DashboardSession


@dataclass(frozen=True, slots=True)
class Session:
    role: str
    expires_at: float  # unix time of the absolute limit
    tag: str  # short, non-secret handle for audit records


def _hash(session_id: str) -> str:
    return hashlib.sha256(session_id.encode()).hexdigest()


def csrf_token(session_id: str) -> str:
    return hmac.new(session_id.encode(), b"sentinel-csrf-v1", hashlib.sha256).hexdigest()


def csrf_matches(session_id: str, presented: str) -> bool:
    return hmac.compare_digest(csrf_token(session_id).encode(), presented.encode())


class SessionStore:
    def __init__(
        self,
        db: Database,
        *,
        idle_s: float,
        absolute_s: float,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._db = db
        self._idle = idle_s
        self._absolute = absolute_s
        self._clock = clock

    def create(self, role: str) -> str:
        session_id = secrets.token_urlsafe(32)
        now = self._clock()
        with self._db.session() as s:
            # Housekeeping: drop sessions that can no longer be used.
            s.execute(
                delete(DashboardSession).where(
                    (DashboardSession.last_seen < now - self._idle)
                    | (DashboardSession.created < now - self._absolute)
                )
            )
            s.add(
                DashboardSession(id_hash=_hash(session_id), role=role, created=now, last_seen=now)
            )
        return session_id

    def get(self, session_id: str) -> Session | None:
        if not session_id or len(session_id) > 128:
            return None
        now = self._clock()
        key = _hash(session_id)
        with self._db.session() as s:
            row = s.get(DashboardSession, key)
            if row is None:
                return None
            if now - row.last_seen > self._idle or now - row.created > self._absolute:
                s.delete(row)
                return None
            row.last_seen = now
            return Session(row.role, row.created + self._absolute, key[:12])

    def delete(self, session_id: str) -> None:
        with self._db.session() as s:
            s.execute(delete(DashboardSession).where(DashboardSession.id_hash == _hash(session_id)))
