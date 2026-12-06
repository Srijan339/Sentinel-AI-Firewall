"""Tenant keys (hashed, revocable), the rate limiter and audit-record hygiene."""

from pathlib import Path

import pytest
from pydantic import SecretStr
from sentinel_core.detectors.base import Category, Detection

from sentinel.auth.keys import KeyStore, hash_key, parse_key
from sentinel.auth.ratelimit import RateLimiter
from sentinel.store.audit import audit_text, prompt_hash
from sentinel.store.db import Database
from sentinel.store.models import ApiKey


@pytest.fixture
def db(tmp_path: Path) -> Database:
    database = Database(f"sqlite:///{(tmp_path / 'audit.db').as_posix()}")
    database.create_all()
    return database


# ---- API keys --------------------------------------------------------------------------


def test_created_key_verifies_and_only_its_hash_is_stored(db: Database) -> None:
    keys = KeyStore(db)
    issued = keys.create(tenant="acme", name="ci")

    principal = keys.verify(issued.key)

    assert principal is not None
    assert principal.tenant == "acme" and principal.key_id == issued.key_id
    with db.session() as s:
        row = s.get(ApiKey, issued.key_id)
        assert row is not None
        assert row.key_hash == hash_key(issued.key)
        assert issued.key not in repr(vars(row))
    secret_part = issued.key.split("_")[-1]
    assert secret_part.encode() not in (db.path or Path()).read_bytes()


@pytest.mark.parametrize(
    "candidate",
    ["", "Bearer", "snt_", "snt_nope_nope", "not-a-key", "snt_" + "a" * 500],
)
def test_malformed_or_unknown_keys_are_rejected(db: Database, candidate: str) -> None:
    KeyStore(db).create(tenant="acme", name="ci")

    assert KeyStore(db).verify(candidate) is None


def test_wrong_secret_for_existing_key_id_is_rejected(db: Database) -> None:
    keys = KeyStore(db)
    issued = keys.create(tenant="acme", name="ci")
    key_id, _ = parse_key(issued.key) or ("", "")

    assert keys.verify(f"snt_{key_id}_{'x' * 43}") is None


def test_revoked_key_is_rejected(db: Database) -> None:
    keys = KeyStore(db)
    issued = keys.create(tenant="acme", name="ci")

    assert keys.revoke(issued.key_id) is True
    assert keys.verify(issued.key) is None
    assert keys.revoke("unknown") is False


def test_keys_are_listed_without_secrets(db: Database) -> None:
    keys = KeyStore(db)
    issued = keys.create(tenant="acme", name="ci")

    listed = keys.list()

    assert [k.key_id for k in listed] == [issued.key_id]
    assert issued.key not in repr(listed)


# ---- Rate limiter ----------------------------------------------------------------------


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_rate_limiter_allows_burst_then_refills() -> None:
    clock = Clock()
    limiter = RateLimiter(per_minute=60, burst=3, clock=clock)

    assert [limiter.check("k").allowed for _ in range(4)] == [True, True, True, False]
    denied = limiter.check("k")
    assert not denied.allowed and denied.retry_after_s == pytest.approx(1.0)

    clock.now += 1.0  # 60/min = one token per second
    assert limiter.check("k").allowed
    assert not limiter.check("k").allowed


def test_rate_limits_are_per_key() -> None:
    limiter = RateLimiter(per_minute=60, burst=1, clock=Clock())

    assert limiter.check("a").allowed
    assert not limiter.check("a").allowed
    assert limiter.check("b").allowed


# ---- Audit hygiene ---------------------------------------------------------------------


def test_prompt_hash_is_salted_and_stable() -> None:
    salt_a, salt_b = SecretStr("salt-a"), SecretStr("salt-b")

    assert prompt_hash(salt_a, "hello") == prompt_hash(salt_a, "hello")
    assert prompt_hash(salt_a, "hello") != prompt_hash(salt_b, "hello")
    assert len(prompt_hash(salt_a, "hello")) == 64


def test_audit_text_redacts_every_detection_regardless_of_confidence() -> None:
    text = "order 9876543210 for jane@example.com"
    dets = [
        Detection(Category.PII, "PHONE_NUMBER", 6, 16, 0.4, "t"),  # below any threshold
        Detection(Category.PII, "EMAIL", 21, 37, 0.95, "t"),
    ]

    stored = audit_text(text, dets, max_chars=1000)

    assert stored == "order <PHONE_1> for <EMAIL_1>"


def test_audit_text_is_truncated() -> None:
    assert audit_text("x" * 50, [], max_chars=10) == "x" * 10 + "..."
