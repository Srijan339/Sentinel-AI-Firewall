"""Any OpenAI-compatible Chat Completions endpoint (OpenAI, Azure-style proxies,
vLLM, Ollama, LM Studio...), selected by base_url."""

from typing import Any

import httpx2
from pydantic import SecretStr

from sentinel.providers.base import (
    ChatMessage,
    Completion,
    GenerationParams,
    ProviderError,
    Usage,
    error_for_status,
)
from sentinel.providers.retry import call_with_retries

NAME = "openai_compat"


class OpenAICompatProvider:
    name = NAME

    def __init__(
        self,
        *,
        base_url: str,
        api_key: SecretStr | None,
        model: str,
        timeout_s: float,
        max_retries: int,
        retry_delay_s: float = 0.5,
        client: httpx2.AsyncClient | None = None,
    ) -> None:
        self._url = base_url.rstrip("/") + "/chat/completions"
        self._api_key = api_key
        self.model = model
        self._timeout_s = timeout_s
        self._max_retries = max_retries
        self._retry_delay_s = retry_delay_s
        self._client = client or httpx2.AsyncClient()

    async def complete(
        self, messages: list[ChatMessage], params: GenerationParams | None = None
    ) -> Completion:
        params = params or GenerationParams()
        payload: dict[str, Any] = {
            "model": params.model or self.model,
            "messages": [{"role": m.role, "content": m.content} for m in messages],
        }
        for key, value in (
            ("temperature", params.temperature),
            ("top_p", params.top_p),
            ("max_tokens", params.max_tokens),
        ):
            if value is not None:
                payload[key] = value
        headers = {"Content-Type": "application/json"}
        if self._api_key is not None:
            headers["Authorization"] = f"Bearer {self._api_key.get_secret_value()}"

        async def attempt() -> Completion:
            try:
                response = await self._client.post(
                    self._url, json=payload, headers=headers, timeout=self._timeout_s
                )
            except httpx2.TimeoutException:
                raise ProviderError(NAME, "timeout", retryable=True) from None
            except httpx2.TransportError:
                raise ProviderError(NAME, "unavailable", retryable=True) from None
            if response.status_code >= 400:
                raise error_for_status(NAME, response.status_code)
            return _parse(response, payload["model"])

        return await call_with_retries(
            NAME,
            attempt,
            timeout_s=self._timeout_s,
            max_retries=self._max_retries,
            base_delay_s=self._retry_delay_s,
        )


def _parse(response: httpx2.Response, requested_model: str) -> Completion:
    try:
        data = response.json()
        choice = data["choices"][0]
        content = choice["message"]["content"] or ""
        if not isinstance(content, str):
            raise TypeError("content is not a string")
        usage = data.get("usage") or {}
        return Completion(
            content=content,
            model=str(data.get("model") or requested_model),
            provider=NAME,
            finish_reason=str(choice.get("finish_reason") or "stop"),
            usage=Usage(
                int(usage.get("prompt_tokens", 0)),
                int(usage.get("completion_tokens", 0)),
                int(usage.get("total_tokens", 0)),
            )
            if usage
            else None,
        )
    except (ValueError, KeyError, IndexError, TypeError, AttributeError):
        raise ProviderError(NAME, "bad_response", retryable=False) from None
