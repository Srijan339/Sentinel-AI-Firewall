"""Tenant API keys: shown once at creation, stored only as a SHA-256 hash.

Format: snt_<key_id>_<secret>. The key id is a lookup handle; the secret is 256
random bits. A fast hash is enough for keys this long (unlike passwords, they
cannot be brute-forced); the comparison is constant-time.
"""

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy import select

from sentinel.store.db import Database
from sentinel.store.models import ApiKey, utcnow

_KEY_RE = re.compile(r"^snt_([0-9a-f]{12})_([A-Za-z0-9_-]{43})$")
_DUMMY_HASH = hashlib.sha256(b"no such key").hexdigest()


@dataclass(frozen=True, slots=True)
class Principal:
    tenant: str
    key_id: str


@dataclass(frozen=True, slots=True)
class IssuedKey:
    key_id: str
    tenant: str
    name: str
    key: str = field(repr=False)  # the only time the plaintext key exists


@dataclass(frozen=True, slots=True)
class KeyInfo:
    key_id: str
    tenant: str
    name: str
    created_at: datetime
    revoked_at: datetime | None


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def parse_key(key: str) -> tuple[str, str] | None:
    m = _KEY_RE.match(key)
    return (m.group(1), m.group(2)) if m else None


class KeyStore:
    def __init__(self, db: Database) -> None:
        self._db = db

    def create(self, *, tenant: str, name: str) -> IssuedKey:
        key_id = secrets.token_hex(6)
        key = f"snt_{key_id}_{secrets.token_urlsafe(32)}"
        with self._db.session() as s:
            s.add(ApiKey(key_id=key_id, tenant=tenant, name=name, key_hash=hash_key(key)))
        return IssuedKey(key_id=key_id, tenant=tenant, name=name, key=key)

    def verify(self, key: str) -> Principal | None:
        parsed = parse_key(key)
        if parsed is None:
            return None
        with self._db.session() as s:
            row = s.get(ApiKey, parsed[0])
            expected = row.key_hash if row is not None else _DUMMY_HASH
            # Always compare, even for an unknown id, so timing reveals nothing.
            matches = hmac.compare_digest(hash_key(key), expected)
            if row is None or not matches or row.revoked_at is not None:
                return None
            return Principal(tenant=row.tenant, key_id=row.key_id)

    def revoke(self, key_id: str) -> bool:
        with self._db.session() as s:
            row = s.get(ApiKey, key_id)
            if row is None:
                return False
            if row.revoked_at is None:
                row.revoked_at = utcnow()
            return True

    def list(self) -> list[KeyInfo]:
        with self._db.session() as s:
            rows = s.scalars(select(ApiKey).order_by(ApiKey.created_at)).all()
            return [KeyInfo(r.key_id, r.tenant, r.name, r.created_at, r.revoked_at) for r in rows]
