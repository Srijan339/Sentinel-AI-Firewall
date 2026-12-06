"""Smoke tests for the operational scripts (seed, key management)."""

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest
from sqlalchemy import func, select

from sentinel.store.db import Database
from sentinel.store.models import ApiKey, AuditEvent

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


def load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def db_url(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    url = f"sqlite:///{(tmp_path / 'demo.db').as_posix()}"
    for var in ("DATABASE_URL", "GEMINI_API_KEY", "SENTINEL_ADMIN_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("SENTINEL_DATABASE_URL", url)
    monkeypatch.setenv("SENTINEL_AUDIT_SALT", "test-salt")
    monkeypatch.chdir(tmp_path)  # no .env files here
    return url


def test_seed_demo_writes_audit_rows_through_the_mock(
    db_url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert load("seed_demo").main(["--requests", "40", "--seed", "1"]) == 0

    db = Database(db_url)
    with db.session() as s:
        decisions = set(s.scalars(select(AuditEvent.decision)).all())
        count = s.scalar(select(func.count(AuditEvent.id)))
    assert count == 40
    assert {"ALLOW", "REDACT", "BLOCK"} <= decisions
    assert "snt_" not in capsys.readouterr().out  # tenant keys are never printed


def test_seed_demo_can_spread_rows_over_a_time_window(db_url: str) -> None:
    from datetime import UTC, datetime, timedelta

    before = datetime.now(UTC)
    assert load("seed_demo").main(["--requests", "30", "--seed", "2", "--spread-hours", "48"]) == 0

    db = Database(db_url)
    with db.session() as s:
        times = [t.replace(tzinfo=UTC) for t in s.scalars(select(AuditEvent.created_at)).all()]
    assert len(times) == 30
    assert min(times) >= before - timedelta(hours=48, minutes=1)
    assert max(times) <= datetime.now(UTC)
    assert max(times) - min(times) > timedelta(hours=12)  # actually spread, not all "now"


def test_seed_demo_spread_keeps_rows_in_insertion_order(db_url: str) -> None:
    # The audit log lists newest first by id, as rows are written in time order. Backdated
    # demo rows must keep that property, or the Audit Logs page shows them out of order.
    assert load("seed_demo").main(["--requests", "30", "--seed", "2", "--spread-hours", "48"]) == 0

    with Database(db_url).session() as s:
        times = list(s.scalars(select(AuditEvent.created_at).order_by(AuditEvent.id)).all())
    assert times == sorted(times)


def test_seed_demo_if_empty_seeds_once(db_url: str, capsys: pytest.CaptureFixture[str]) -> None:
    # The container runs this on every start; only a fresh database gets demo rows.
    seed = load("seed_demo")
    assert seed.main(["--requests", "20", "--if-empty"]) == 0
    assert seed.main(["--requests", "20", "--if-empty"]) == 0

    with Database(db_url).session() as s:
        assert s.scalar(select(func.count(AuditEvent.id))) == 20
    assert "already has audit rows" in capsys.readouterr().out


def test_manage_keys_create_list_revoke(db_url: str, capsys: pytest.CaptureFixture[str]) -> None:
    keys = load("manage_keys")

    assert keys.main(["create", "--tenant", "acme", "--name", "ci"]) == 0
    out = capsys.readouterr().out
    key_id = out.split("key_id: ")[1].split()[0]
    assert "snt_" in out  # shown once, at creation

    assert keys.main(["revoke", key_id]) == 0
    assert keys.main(["revoke", "nope"]) == 1
    keys.main(["list"])
    assert "revoked" in capsys.readouterr().out
    with Database(db_url).session() as s:
        assert s.get(ApiKey, key_id) is not None


def test_hash_password_prints_a_verifiable_hash_and_never_the_password(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from sentinel.auth.passwords import verify_password

    module = load("hash_password")
    monkeypatch.setattr(module, "hash_password", lambda p: real_hash(p, log_n=10))
    monkeypatch.setattr(module.getpass, "getpass", lambda prompt="": "a long test password")

    assert module.main([]) == 0
    out = capsys.readouterr().out.strip()
    assert "a long test password" not in out
    assert out.startswith("TOKENVEIL_ADMIN_PASSWORD_HASH=")
    assert verify_password(
        "a long test password", out.removeprefix("TOKENVEIL_ADMIN_PASSWORD_HASH=")
    )


def test_hash_password_rejects_short_or_mismatched_input(monkeypatch: pytest.MonkeyPatch) -> None:
    module = load("hash_password")
    answers = iter(["short", "a long test password", "a different password"])
    monkeypatch.setattr(module.getpass, "getpass", lambda prompt="": next(answers))

    assert module.main([]) == 2  # too short
    assert module.main([]) == 2  # mismatch


def real_hash(password: str, *, log_n: int) -> str:
    from sentinel.auth.passwords import hash_password

    return hash_password(password, log_n=log_n)
