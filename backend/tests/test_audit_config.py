"""Production defaults for the audit log: no prompt text unless asked for, and the
prompt-hash HMAC key must come from the environment."""

from pathlib import Path

import pytest
from pydantic import SecretStr
from sqlalchemy import select

from sentinel.auth.passwords import hash_password
from sentinel.config import Settings
from sentinel.main import create_app
from sentinel.store.models import AuditEvent
from tests.gateway_helpers import EMAIL, make_gateway

# Production also requires an admin password hash; supply one so these tests
# exercise only the audit settings.
ADMIN_HASH = hash_password("a long test-only password", log_n=10)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("SENTINEL_ENV", "SENTINEL_AUDIT_STORE_TEXT", "SENTINEL_AUDIT_SALT"):
        monkeypatch.delenv(var, raising=False)


@pytest.mark.parametrize(
    ("env", "explicit", "expected"),
    [
        ("development", None, True),
        ("test", None, True),
        ("production", None, False),
        ("production", "true", True),
        ("development", "false", False),
    ],
)
def test_audit_text_default_depends_on_env(
    monkeypatch: pytest.MonkeyPatch, env: str, explicit: str | None, expected: bool
) -> None:
    monkeypatch.setenv("SENTINEL_ENV", env)
    if explicit is not None:
        monkeypatch.setenv("SENTINEL_AUDIT_STORE_TEXT", explicit)

    assert Settings(_env_file=None).store_audit_text is expected


def test_production_audit_rows_hold_no_prompt_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    gw = make_gateway(
        tmp_path, monkeypatch, env="production", admin_password_hash=SecretStr(ADMIN_HASH)
    )

    gw.chat(f"Email {EMAIL} the weekly report.")

    db = gw.client.app.state.sentinel.db  # type: ignore[attr-defined]
    with db.session() as s:
        row = s.scalars(select(AuditEvent)).one()
    assert row.redacted_prompt is None
    assert len(row.prompt_hash) == 64  # the salted hash is still kept


def test_production_refuses_to_start_without_an_audit_salt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("SENTINEL_DATABASE_URL", f"sqlite:///{(tmp_path / 'p.db').as_posix()}")
    monkeypatch.setenv("SENTINEL_ENV", "production")
    monkeypatch.setenv("SENTINEL_ADMIN_PASSWORD_HASH", ADMIN_HASH)

    with pytest.raises(ValueError, match="SENTINEL_AUDIT_SALT"):
        create_app(Settings(_env_file=None))


def test_audit_salt_is_read_from_the_environment_and_never_exposed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    salt = "env-salt-0123456789abcdef"
    monkeypatch.setenv("SENTINEL_AUDIT_SALT", salt)
    settings = Settings(_env_file=None)

    assert settings.audit_salt == SecretStr(salt)
    assert salt not in repr(settings) and salt not in str(settings.model_dump())

    gw = make_gateway(tmp_path, monkeypatch, audit_salt=SecretStr(salt))
    gw.chat("hello")
    assert salt.encode() not in gw.db_bytes()
    assert salt not in gw.client.get("/health").text


def test_development_without_a_salt_uses_a_random_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    a = make_gateway(tmp_path / "a", monkeypatch, audit_salt=None)
    b = make_gateway(tmp_path / "b", monkeypatch, audit_salt=None)

    salt_a = a.client.app.state.sentinel.audit_salt.get_secret_value()  # type: ignore[attr-defined]
    salt_b = b.client.app.state.sentinel.audit_salt.get_secret_value()  # type: ignore[attr-defined]
    assert len(salt_a) == 64 and salt_a != salt_b
