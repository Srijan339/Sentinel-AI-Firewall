"""TOKENVEIL_* environment names, with the old SENTINEL_* names kept as deprecated aliases.

Rules:
- In one source (the process environment, or the .env files), the new name wins over
  the old one.
- Both names set to different values in one source is a startup error that names both
  variables, never their values.
- An old name still works but gives a FutureWarning that names the variable, never its
  value.
- The process environment beats .env files, whichever names are used.
"""

import os
import warnings
from pathlib import Path

import pytest

from sentinel.config import Settings

SALT = "salt-value-that-must-never-be-printed"
OTHER_SALT = "a-different-salt-value-never-printed"


@pytest.fixture(autouse=True)
def clean_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """No TOKENVEIL_*/SENTINEL_* variable from the developer's shell, and no .env file
    in the working directory."""
    for name in list(os.environ):
        if name.upper().startswith(("TOKENVEIL_", "SENTINEL_")) or name.upper() in {
            "DATABASE_URL",
            "GEMINI_API_KEY",
        }:
            monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)


def env_file(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "test.env"
    path.write_text(text, encoding="utf-8")
    return path


# ---- Process environment ------------------------------------------------------------


def test_new_names_are_read_without_a_warning(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TOKENVEIL_POLICY", "fintech-pci")
    monkeypatch.setenv("TOKENVEIL_DEMO_MODE", "true")
    monkeypatch.setenv("TOKENVEIL_TRUSTED_PROXIES", '["10.0.0.0/8"]')
    monkeypatch.setenv("TOKENVEIL_AUDIT_SALT", SALT)

    with warnings.catch_warnings():
        warnings.simplefilter("error")  # any warning fails the test
        settings = Settings(_env_file=None)

    assert settings.policy == "fintech-pci"
    assert settings.demo_mode is True
    assert settings.trusted_proxies == ["10.0.0.0/8"]
    assert settings.audit_salt is not None
    assert settings.audit_salt.get_secret_value() == SALT


def test_old_names_still_work_with_a_warning_that_names_the_variable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SENTINEL_POLICY", "fintech-pci")
    monkeypatch.setenv("SENTINEL_AUDIT_SALT", SALT)

    with pytest.warns(FutureWarning) as record:
        settings = Settings(_env_file=None)

    assert settings.policy == "fintech-pci"
    assert settings.audit_salt is not None
    assert settings.audit_salt.get_secret_value() == SALT
    text = " ".join(str(w.message) for w in record)
    assert "SENTINEL_POLICY" in text and "TOKENVEIL_POLICY" in text
    assert "SENTINEL_AUDIT_SALT" in text
    assert SALT not in text


def test_the_new_name_wins_when_both_are_equal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TOKENVEIL_POLICY", "fintech-pci")
    monkeypatch.setenv("SENTINEL_POLICY", "fintech-pci")

    with pytest.warns(FutureWarning, match="SENTINEL_POLICY"):
        settings = Settings(_env_file=None)

    assert settings.policy == "fintech-pci"


def test_different_values_under_both_names_stop_startup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TOKENVEIL_AUDIT_SALT", SALT)
    monkeypatch.setenv("SENTINEL_AUDIT_SALT", OTHER_SALT)

    with pytest.raises(ValueError) as exc:
        Settings(_env_file=None)

    message = str(exc.value)
    assert "TOKENVEIL_AUDIT_SALT" in message and "SENTINEL_AUDIT_SALT" in message
    assert SALT not in message and OTHER_SALT not in message


def test_an_empty_new_name_does_not_conflict(monkeypatch: pytest.MonkeyPatch) -> None:
    # Empty values are ignored (env_ignore_empty), so the old name applies.
    monkeypatch.setenv("TOKENVEIL_POLICY", "")
    monkeypatch.setenv("SENTINEL_POLICY", "fintech-pci")

    with pytest.warns(FutureWarning, match="SENTINEL_POLICY"):
        settings = Settings(_env_file=None)

    assert settings.policy == "fintech-pci"


def test_unrelated_old_prefix_variables_are_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    # Read by the entrypoint or the Vite dev server, not by Settings: no warning here.
    monkeypatch.setenv("SENTINEL_SEED_DEMO", "true")
    monkeypatch.setenv("SENTINEL_BACKEND_URL", "http://localhost:8000")

    with warnings.catch_warnings():
        warnings.simplefilter("error")
        Settings(_env_file=None)


# ---- Database URL (alias names) -----------------------------------------------------


def test_database_url_names_in_order_of_precedence(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    std = f"sqlite:///{(tmp_path / 'std.db').as_posix()}"
    new = f"sqlite:///{(tmp_path / 'new.db').as_posix()}"

    monkeypatch.setenv("TOKENVEIL_DATABASE_URL", new)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert Settings(_env_file=None).database_url == new

    monkeypatch.setenv("DATABASE_URL", std)  # the standard name wins
    assert Settings(_env_file=None).database_url == std


def test_old_database_url_name_warns_and_conflicts_like_the_others(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    old = f"sqlite:///{(tmp_path / 'old.db').as_posix()}"
    monkeypatch.setenv("SENTINEL_DATABASE_URL", old)
    with pytest.warns(FutureWarning, match="SENTINEL_DATABASE_URL"):
        assert Settings(_env_file=None).database_url == old

    monkeypatch.setenv("TOKENVEIL_DATABASE_URL", f"sqlite:///{(tmp_path / 'x.db').as_posix()}")
    with pytest.raises(ValueError, match="TOKENVEIL_DATABASE_URL"):
        Settings(_env_file=None)


# ---- .env files -----------------------------------------------------------------------


def test_env_file_accepts_both_names(tmp_path: Path) -> None:
    assert Settings(_env_file=env_file(tmp_path, "TOKENVEIL_POLICY=fintech-pci\n")).policy == (
        "fintech-pci"
    )
    with pytest.warns(FutureWarning, match="SENTINEL_POLICY"):
        settings = Settings(_env_file=env_file(tmp_path, "SENTINEL_POLICY=healthcare-hipaa\n"))
    assert settings.policy == "healthcare-hipaa"


def test_env_file_conflict_stops_startup(tmp_path: Path) -> None:
    path = env_file(tmp_path, f"TOKENVEIL_AUDIT_SALT={SALT}\nSENTINEL_AUDIT_SALT={OTHER_SALT}\n")
    with pytest.raises(ValueError) as exc:
        Settings(_env_file=path)
    assert "SENTINEL_AUDIT_SALT" in str(exc.value)
    assert SALT not in str(exc.value) and OTHER_SALT not in str(exc.value)


def test_process_env_beats_the_env_file_whatever_the_names(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    path = env_file(tmp_path, "TOKENVEIL_POLICY=healthcare-hipaa\n")
    monkeypatch.setenv("SENTINEL_POLICY", "fintech-pci")

    with pytest.warns(FutureWarning, match="SENTINEL_POLICY"):
        settings = Settings(_env_file=path)

    assert settings.policy == "fintech-pci"  # not a conflict: different sources


def test_env_file_none_reads_no_env_file_under_either_name(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text(
        "TOKENVEIL_POLICY=fintech-pci\nSENTINEL_DEMO_MODE=true\n", encoding="utf-8"
    )

    with warnings.catch_warnings():
        warnings.simplefilter("error")
        settings = Settings(_env_file=None)

    assert settings.policy == "default"
    assert settings.demo_mode is False


# ---- Messages -------------------------------------------------------------------------


def test_startup_errors_name_the_new_variable(monkeypatch: pytest.MonkeyPatch) -> None:
    from sentinel.main import create_app

    monkeypatch.setenv("TOKENVEIL_ENV", "production")
    with pytest.raises(ValueError, match="TOKENVEIL_ADMIN_PASSWORD_HASH"):
        create_app(Settings(_env_file=None))
