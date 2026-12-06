from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sentinel.config import Settings
from sentinel.main import create_app


@pytest.fixture
def settings(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Settings:
    """Settings isolated from the developer's shell and .env files: no API keys, and a
    throwaway database."""
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("SENTINEL_DATABASE_URL", f"sqlite:///{(tmp_path / 'test.db').as_posix()}")
    return Settings(_env_file=None)


@pytest.fixture
def client(settings: Settings) -> TestClient:
    return TestClient(create_app(settings))
