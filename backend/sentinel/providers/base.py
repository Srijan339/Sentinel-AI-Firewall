"""The contract every LLM provider implements."""

from dataclasses import dataclass
from typing import Literal, Protocol, runtime_checkable


@dataclass(frozen=True, slots=True)
class ChatMessage:
    role: Literal["system", "user", "assistant"]
    content: str


@dataclass(frozen=True, slots=True)
class Completion:
    content: str
    model: str
    provider: str


@runtime_checkable
class LLMProvider(Protocol):
    name: str

    async def complete(self, messages: list[ChatMessage]) -> Completion: ...
