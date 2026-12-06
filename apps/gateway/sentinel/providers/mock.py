"""A deterministic, offline LLM so the whole gateway runs with no API key.

It echoes the last user message verbatim. That makes redaction tokens such as
<PERSON_1> visible in the reply, so the demo can show them being restored.
"""

from sentinel.providers.base import ChatMessage, Completion, GenerationParams, Usage


class MockProvider:
    name = "mock"
    model = "sentinel-mock-1"

    async def complete(
        self, messages: list[ChatMessage], params: GenerationParams | None = None
    ) -> Completion:
        last_user = next((m.content for m in reversed(messages) if m.role == "user"), "")
        content = (
            f"[mock LLM] I received {len(last_user)} characters. "
            f'Here is what reached me: "{last_user}"'
        )
        prompt_words = sum(len(m.content.split()) for m in messages)
        reply_words = len(content.split())
        return Completion(
            content=content,
            model=self.model,
            provider=self.name,
            usage=Usage(prompt_words, reply_words, prompt_words + reply_words),
        )
