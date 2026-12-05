import pytest

from sentinel.config import Settings

FAKE_KEY = "test-key-not-real"


def test_defaults_need_no_secrets(settings: Settings) -> None:
    assert settings.gemini_api_key is None
    assert settings.resolved_provider == "mock"
    assert settings.enable_ner is False
    assert settings.enable_llm_judge is False


def test_gemini_key_is_read_from_env_and_switches_provider(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", FAKE_KEY)

    settings = Settings(_env_file=None)

    assert settings.gemini_api_key is not None
    assert settings.gemini_api_key.get_secret_value() == FAKE_KEY
    assert settings.resolved_provider == "gemini"


def test_explicit_provider_overrides_auto(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", FAKE_KEY)
    monkeypatch.setenv("SENTINEL_PROVIDER", "mock")

    assert Settings(_env_file=None).resolved_provider == "mock"


def test_secret_is_masked_in_repr(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", FAKE_KEY)

    settings = Settings(_env_file=None)

    assert FAKE_KEY not in repr(settings)
    assert FAKE_KEY not in str(settings.model_dump())


def test_empty_key_counts_as_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "")

    settings = Settings(_env_file=None)

    assert settings.gemini_api_key is None
    assert settings.resolved_provider == "mock"
