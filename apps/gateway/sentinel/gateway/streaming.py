"""Buffer-and-scan streaming: turn a finished, scanned and restored chat completion
into OpenAI-style server-sent events.

There is no progressive streaming on purpose: the outbound scan needs the whole
reply, and a partly streamed secret cannot be taken back. Clients that require
stream=true keep working; they just get no time-to-first-token gain.
"""

import json
from collections.abc import Iterator
from typing import Any

CHUNK_CHARS = 64


def _event(payload: dict[str, Any] | str) -> str:
    data = payload if isinstance(payload, str) else json.dumps(payload, separators=(",", ":"))
    return f"data: {data}\n\n"


def sse_events(completion: dict[str, Any]) -> Iterator[str]:
    """Yield SSE events for a completed `chat.completion` dict, then "[DONE]"."""
    choice = completion["choices"][0]
    content: str | None = choice["message"]["content"]

    def chunk(delta: dict[str, Any], finish: str | None = None, **extra: Any) -> str:
        return _event(
            {
                "id": completion["id"],
                "object": "chat.completion.chunk",
                "created": completion["created"],
                "model": completion["model"],
                "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
                **extra,
            }
        )

    yield chunk({"role": "assistant", "content": ""})
    for i in range(0, len(content or ""), CHUNK_CHARS):
        yield chunk({"content": (content or "")[i : i + CHUNK_CHARS]})
    yield chunk(
        {},
        choice["finish_reason"],
        usage=completion.get("usage"),
        sentinel=completion["sentinel"],
    )
    yield _event("[DONE]")
