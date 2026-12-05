"""The contract every LLM provider implements."""

from dataclasses import dataclass
from typing import Literal, Protocol, runtime_checkable

Role = Literal["system", "user", "assistant"]
ErrorKind = Literal["timeout", "unavailable", "rate_limited", "auth", "bad_request", "bad_response"]


@dataclass(frozen=True, slots=True)
class ChatMessage:
    role: Role
    content: str


@dataclass(frozen=True, slots=True)
class GenerationParams:
    """Optional sampling parameters; None means "provider default"."""

    model: str | None = None
    temperature: float | None = None
    top_p: float | None = None
    max_tokens: int | None = None


@dataclass(frozen=True, slots=True)
class Usage:
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int


@dataclass(frozen=True, slots=True)
class Completion:
    content: str
    model: str
    provider: str
    finish_reason: str = "stop"
    usage: Usage | None = None


class ProviderError(Exception):
    """A provider call failed. The message is safe to log: no prompt, reply or key."""

    def __init__(
        self, provider: str, kind: ErrorKind, *, status: int | None = None, retryable: bool
    ) -> None:
        self.provider = provider
        self.kind = kind
        self.status = status
        self.retryable = retryable
        suffix = f" (HTTP {status})" if status is not None else ""
        super().__init__(f"{provider}: {kind}{suffix}")


def error_for_status(provider: str, status: int) -> ProviderError:
    """Map an upstream HTTP status to a ProviderError. 429 and 5xx are retryable."""
    if status == 429:
        return ProviderError(provider, "rate_limited", status=status, retryable=True)
    if status >= 500:
        return ProviderError(provider, "unavailable", status=status, retryable=True)
    if status in (401, 403):
        return ProviderError(provider, "auth", status=status, retryable=False)
    return ProviderError(provider, "bad_request", status=status, retryable=False)


@runtime_checkable
class LLMProvider(Protocol):
    name: str

    async def complete(
        self, messages: list[ChatMessage], params: GenerationParams | None = None
    ) -> Completion: ...
