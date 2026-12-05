import pytest
from fastapi.testclient import TestClient

from sentinel.config import Settings
from sentinel.main import create_app


@pytest.fixture
def settings(monkeypatch: pytest.MonkeyPatch) -> Settings:
    """Settings isolated from the developer's shell and .env files: no API keys."""
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    return Settings(_env_file=None)


@pytest.fixture
def client(settings: Settings) -> TestClient:
    return TestClient(create_app(settings))
