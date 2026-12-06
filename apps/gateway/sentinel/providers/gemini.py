"""Google Gemini through the official google-genai SDK (async client).

System messages become `system_instruction`; assistant turns use the "model" role.
The SDK's own retries are turned off so `call_with_retries` is the only retry loop.
"""

import httpx2
from google import genai
from google.genai import errors, types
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

NAME = "gemini"


class GeminiProvider:
    name = NAME

    def __init__(
        self,
        *,
        api_key: SecretStr,
        model: str,
        timeout_s: float,
        max_retries: int,
        retry_delay_s: float = 0.5,
        http_client: httpx2.AsyncClient | None = None,
    ) -> None:
        self.model = model
        self._timeout_s = timeout_s
        self._max_retries = max_retries
        self._retry_delay_s = retry_delay_s
        self._client = genai.Client(
            api_key=api_key.get_secret_value(),
            http_options=types.HttpOptions(
                timeout=int(timeout_s * 1000),
                retry_options=types.HttpRetryOptions(attempts=1),
                httpx_async_client=http_client,
            ),
        )

    async def complete(
        self, messages: list[ChatMessage], params: GenerationParams | None = None
    ) -> Completion:
        params = params or GenerationParams()
        model = params.model or self.model
        system = "\n\n".join(m.content for m in messages if m.role == "system") or None
        contents = [
            types.Content(
                role="user" if m.role == "user" else "model", parts=[types.Part(text=m.content)]
            )
            for m in messages
            if m.role != "system"
        ]
        config = types.GenerateContentConfig(
            system_instruction=system,
            temperature=params.temperature,
            top_p=params.top_p,
            max_output_tokens=params.max_tokens,
        )

        async def attempt() -> Completion:
            try:
                response = await self._client.aio.models.generate_content(
                    model=model, contents=contents, config=config
                )
            except errors.APIError as exc:
                raise error_for_status(NAME, exc.code) from None
            except httpx2.TimeoutException:
                raise ProviderError(NAME, "timeout", retryable=True) from None
            except httpx2.TransportError:
                raise ProviderError(NAME, "unavailable", retryable=True) from None
            return _to_completion(response, model)

        return await call_with_retries(
            NAME,
            attempt,
            timeout_s=self._timeout_s,
            max_retries=self._max_retries,
            base_delay_s=self._retry_delay_s,
        )


def _to_completion(response: types.GenerateContentResponse, model: str) -> Completion:
    candidate = response.candidates[0] if response.candidates else None
    reason = candidate.finish_reason if candidate is not None else None
    # Gemini's own safety filter can return no text; report it the OpenAI way.
    blocked = reason is not None and reason.name in {"SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST"}
    finish = "content_filter" if blocked or candidate is None else _finish(reason)
    meta = response.usage_metadata
    usage = (
        Usage(
            meta.prompt_token_count or 0,
            meta.candidates_token_count or 0,
            meta.total_token_count or 0,
        )
        if meta is not None
        else None
    )
    try:
        text = response.text or ""
    except ValueError:  # some SDK versions raise instead of returning None when blocked
        text = ""
    return Completion(
        content=text,
        model=response.model_version or model,
        provider=NAME,
        finish_reason=finish,
        usage=usage,
    )


def _finish(reason: types.FinishReason | None) -> str:
    if reason is not None and reason.name == "MAX_TOKENS":
        return "length"
    return "stop"
