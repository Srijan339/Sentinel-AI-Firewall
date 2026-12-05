import asyncio

import pytest

from sentinel.config import Settings
from sentinel.providers import get_provider
from sentinel.providers.base import ChatMessage
from sentinel.providers.mock import MockProvider


def _run(provider: MockProvider, messages: list[ChatMessage]) -> str:
    return asyncio.run(provider.complete(messages)).content


def test_mock_is_deterministic() -> None:
    provider = MockProvider()
    messages = [ChatMessage(role="user", content="Summarise <PERSON_1>'s visit.")]

    assert _run(provider, messages) == _run(provider, messages)


def test_mock_echoes_last_user_message_so_tokens_round_trip() -> None:
    messages = [
        ChatMessage(role="system", content="You are helpful."),
        ChatMessage(role="user", content="first"),
        ChatMessage(role="assistant", content="ok"),
        ChatMessage(role="user", content="Email <EMAIL_1> about <CARD_1>"),
    ]

    reply = _run(MockProvider(), messages)

    assert "<EMAIL_1>" in reply
    assert "<CARD_1>" in reply
    assert "first" not in reply


def test_mock_reports_model_and_provider() -> None:
    completion = asyncio.run(MockProvider().complete([ChatMessage(role="user", content="hi")]))

    assert completion.provider == "mock"
    assert completion.model == MockProvider.model


def test_factory_returns_mock_without_keys(settings: Settings) -> None:
    assert isinstance(get_provider(settings), MockProvider)


def test_factory_fails_loudly_for_unimplemented_provider(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SENTINEL_PROVIDER", "gemini")

    with pytest.raises(NotImplementedError, match="gemini"):
        get_provider(Settings(_env_file=None))
