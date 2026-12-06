"""Shared fixtures for tests that drive the real FastAPI app."""

from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

import httpx2
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sentinel_core.detectors.base import Detector

from sentinel.auth.keys import KeyStore
from sentinel.config import Settings
from sentinel.main import create_app
from sentinel.providers.base import ChatMessage, Completion, GenerationParams, LLMProvider
from sentinel.providers.mock import MockProvider

ADMIN_KEY = "admin-test-key-not-real-0123456789"
CARD = "4111 1111 1111 1111"  # standard test card number (Luhn-valid)
EMAIL = "jane.doe@example.com"


class RecordingProvider:
    """The mock LLM, plus a record of exactly what reached it."""

    name = "mock"

    def __init__(self, reply: str | None = None, error: Exception | None = None) -> None:
        self.calls: list[list[ChatMessage]] = []
        self._reply = reply
        self._error = error
        self._mock = MockProvider()

    async def complete(
        self, messages: list[ChatMessage], params: GenerationParams | None = None
    ) -> Completion:
        self.calls.append(list(messages))
        if self._error is not None:
            raise self._error
        if self._reply is not None:
            return Completion(content=self._reply, model="recording", provider=self.name)
        return await self._mock.complete(messages, params)

    @property
    def seen_text(self) -> str:
        return "\n".join(m.content for call in self.calls for m in call)


@dataclass
class Gateway:
    client: TestClient
    provider: RecordingProvider | LLMProvider
    key: str
    db_dir: Path
    settings: Settings
    extra: dict[str, str] = field(default_factory=dict)

    @property
    def auth(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.key}"}

    @property
    def admin(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {ADMIN_KEY}"}

    def chat(self, *contents: str, system: str | None = None, **extra: object) -> httpx2.Response:
        messages = [{"role": "system", "content": system}] if system else []
        messages += [{"role": "user", "content": c} for c in contents]
        return self.client.post(
            "/v1/chat/completions",
            json={"model": "auto", "messages": messages, **extra},
            headers=self.auth,
        )

    def db_bytes(self) -> bytes:
        """Every byte the audit database holds on disk, WAL included."""
        return b"".join(p.read_bytes() for p in sorted(self.db_dir.glob("audit.db*")))


def make_gateway(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    provider: LLMProvider | None = None,
    detectors: Sequence[Detector] | None = None,
    **overrides: object,
) -> Gateway:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("SENTINEL_DATABASE_URL", f"sqlite:///{(tmp_path / 'audit.db').as_posix()}")
    values: dict[str, object] = {
        "admin_api_key": SecretStr(ADMIN_KEY),
        "audit_salt": SecretStr("test-salt"),
        "rate_limit_burst": 1000,
        **overrides,
    }
    settings = Settings(_env_file=None, **values)  # type: ignore[arg-type]
    recording = provider or RecordingProvider()
    app = create_app(settings, provider=recording, detectors=detectors)
    key = KeyStore(app.state.sentinel.db).create(tenant="acme", name="tests").key
    return Gateway(TestClient(app), recording, key, tmp_path, settings)
