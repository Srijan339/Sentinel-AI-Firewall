"""Real providers against mocked HTTP: no network, no real keys."""

import asyncio
import json
from collections.abc import Callable

import httpx2
import pytest
from pydantic import SecretStr

from sentinel.config import Settings
from sentinel.providers import get_provider
from sentinel.providers.base import ChatMessage, Completion, GenerationParams, ProviderError
from sentinel.providers.gemini import GeminiProvider
from sentinel.providers.openai_compat import OpenAICompatProvider
from sentinel.providers.retry import call_with_retries

FAKE_KEY = "fake-test-key-0000"
PROMPT = "a prompt that must never appear in errors"
MESSAGES = [
    ChatMessage("system", "You are terse."),
    ChatMessage("user", PROMPT),
]

Handler = Callable[[httpx2.Request], httpx2.Response]


class Recorder:
    """A MockTransport handler that records requests and replays canned responses."""

    def __init__(self, *responses: httpx2.Response | Exception) -> None:
        self.responses = list(responses)
        self.requests: list[httpx2.Request] = []

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        item = self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]
        if isinstance(item, Exception):
            raise item
        return item


def run(coro: object) -> Completion:
    return asyncio.run(coro)  # type: ignore[arg-type]


# ---- openai_compat -------------------------------------------------------------------


def openai_reply(content: str = "hello") -> httpx2.Response:
    return httpx2.Response(
        200,
        json={
            "model": "upstream-model-1",
            "choices": [
                {"message": {"role": "assistant", "content": content}, "finish_reason": "stop"}
            ],
            "usage": {"prompt_tokens": 5, "completion_tokens": 1, "total_tokens": 6},
        },
    )


def openai(rec: Recorder, retries: int = 2, timeout_s: float = 5.0) -> OpenAICompatProvider:
    return OpenAICompatProvider(
        base_url="https://llm.invalid/v1/",
        api_key=SecretStr(FAKE_KEY),
        model="cfg-model",
        timeout_s=timeout_s,
        max_retries=retries,
        retry_delay_s=0,
        client=httpx2.AsyncClient(transport=httpx2.MockTransport(rec)),
    )


def test_openai_compat_sends_chat_request_and_parses_reply() -> None:
    rec = Recorder(openai_reply("hi there"))

    out = run(openai(rec).complete(MESSAGES, GenerationParams(temperature=0.2, max_tokens=50)))

    (req,) = rec.requests
    assert str(req.url) == "https://llm.invalid/v1/chat/completions"
    assert req.headers["authorization"] == f"Bearer {FAKE_KEY}"
    body = json.loads(req.content)
    assert body["model"] == "cfg-model"
    assert body["messages"] == [
        {"role": "system", "content": "You are terse."},
        {"role": "user", "content": PROMPT},
    ]
    assert body["temperature"] == 0.2 and body["max_tokens"] == 50 and "top_p" not in body
    assert out.content == "hi there"
    assert out.model == "upstream-model-1"
    assert out.usage is not None and out.usage.total_tokens == 6


def test_openai_compat_request_model_overrides_configured_model() -> None:
    rec = Recorder(openai_reply())

    run(openai(rec).complete(MESSAGES, GenerationParams(model="other")))

    assert json.loads(rec.requests[0].content)["model"] == "other"


def test_openai_compat_retries_5xx_then_succeeds() -> None:
    rec = Recorder(httpx2.Response(503), httpx2.Response(502), openai_reply("ok"))

    out = run(openai(rec).complete(MESSAGES))

    assert out.content == "ok"
    assert len(rec.requests) == 3


def test_openai_compat_gives_up_after_max_retries() -> None:
    rec = Recorder(httpx2.Response(503))

    with pytest.raises(ProviderError) as info:
        run(openai(rec, retries=2).complete(MESSAGES))

    assert info.value.kind == "unavailable" and info.value.status == 503
    assert len(rec.requests) == 3


@pytest.mark.parametrize(("status", "kind"), [(400, "bad_request"), (401, "auth"), (403, "auth")])
def test_openai_compat_does_not_retry_client_errors(status: int, kind: str) -> None:
    rec = Recorder(httpx2.Response(status))

    with pytest.raises(ProviderError) as info:
        run(openai(rec).complete(MESSAGES))

    assert info.value.kind == kind
    assert len(rec.requests) == 1


def test_openai_compat_retries_rate_limit() -> None:
    rec = Recorder(httpx2.Response(429), openai_reply())

    run(openai(rec).complete(MESSAGES))

    assert len(rec.requests) == 2


def test_openai_compat_timeout_becomes_provider_error() -> None:
    rec = Recorder(httpx2.ReadTimeout("slow"))

    with pytest.raises(ProviderError) as info:
        run(openai(rec, retries=1).complete(MESSAGES))

    assert info.value.kind == "timeout"
    assert len(rec.requests) == 2


def test_openai_compat_connection_error_becomes_provider_error() -> None:
    rec = Recorder(httpx2.ConnectError("refused"))

    with pytest.raises(ProviderError) as info:
        run(openai(rec, retries=0).complete(MESSAGES))

    assert info.value.kind == "unavailable"


@pytest.mark.parametrize(
    "response",
    [
        httpx2.Response(200, text="not json"),
        httpx2.Response(200, json={"choices": []}),
        httpx2.Response(200, json={"choices": [{"message": {"content": 42}}]}),
    ],
)
def test_openai_compat_malformed_reply_is_bad_response(response: httpx2.Response) -> None:
    with pytest.raises(ProviderError) as info:
        run(openai(Recorder(response)).complete(MESSAGES))

    assert info.value.kind == "bad_response"


def test_provider_errors_never_contain_key_or_prompt() -> None:
    for rec in (Recorder(httpx2.Response(401)), Recorder(httpx2.ReadTimeout(PROMPT))):
        with pytest.raises(ProviderError) as info:
            run(openai(rec, retries=0).complete(MESSAGES))
        text = f"{info.value!s} {info.value!r} {info.value.__cause__!r}"
        assert FAKE_KEY not in text and PROMPT not in text


# ---- gemini ----------------------------------------------------------------------------


def gemini_reply(text: str = "gemini says hi", finish: str = "STOP") -> httpx2.Response:
    candidate: dict[str, object] = {"finishReason": finish, "index": 0}
    if text:
        candidate["content"] = {"role": "model", "parts": [{"text": text}]}
    return httpx2.Response(
        200,
        json={
            "candidates": [candidate],
            "usageMetadata": {
                "promptTokenCount": 7,
                "candidatesTokenCount": 3,
                "totalTokenCount": 10,
            },
            "modelVersion": "gemini-test-001",
        },
    )


def gemini(rec: Recorder, retries: int = 2) -> GeminiProvider:
    return GeminiProvider(
        api_key=SecretStr(FAKE_KEY),
        model="gemini-test",
        timeout_s=5.0,
        max_retries=retries,
        retry_delay_s=0,
        http_client=httpx2.AsyncClient(transport=httpx2.MockTransport(rec)),
    )


def test_gemini_maps_messages_and_parses_reply() -> None:
    rec = Recorder(gemini_reply())
    messages = [*MESSAGES, ChatMessage("assistant", "ok"), ChatMessage("user", "again")]

    out = run(gemini(rec).complete(messages, GenerationParams(max_tokens=20)))

    (req,) = rec.requests
    assert req.url.path.endswith("models/gemini-test:generateContent")
    assert req.headers["x-goog-api-key"] == FAKE_KEY
    assert FAKE_KEY not in str(req.url)  # key in a header, never in the URL
    body = json.loads(req.content)
    assert body["systemInstruction"]["parts"][0]["text"] == "You are terse."
    assert [c["role"] for c in body["contents"]] == ["user", "model", "user"]
    assert body["generationConfig"]["maxOutputTokens"] == 20
    assert out.content == "gemini says hi"
    assert out.model == "gemini-test-001"
    assert out.usage is not None and out.usage.total_tokens == 10


def test_gemini_retries_server_errors() -> None:
    rec = Recorder(httpx2.Response(500, json={"error": {"code": 500}}), gemini_reply("ok"))

    assert run(gemini(rec).complete(MESSAGES)).content == "ok"
    assert len(rec.requests) == 2


def test_gemini_auth_error_is_not_retried() -> None:
    rec = Recorder(httpx2.Response(403, json={"error": {"code": 403, "message": "denied"}}))

    with pytest.raises(ProviderError) as info:
        run(gemini(rec).complete(MESSAGES))

    assert info.value.kind == "auth"
    assert len(rec.requests) == 1


def test_gemini_timeout_becomes_provider_error() -> None:
    rec = Recorder(httpx2.ReadTimeout("slow"))

    with pytest.raises(ProviderError) as info:
        run(gemini(rec, retries=1).complete(MESSAGES))

    assert info.value.kind in {"timeout", "unavailable"}
    assert len(rec.requests) == 2


def test_gemini_safety_block_is_reported_as_content_filter() -> None:
    out = run(gemini(Recorder(gemini_reply(text="", finish="SAFETY"))).complete(MESSAGES))

    assert out.content == ""
    assert out.finish_reason == "content_filter"


# ---- retry helper and factory ------------------------------------------------------------


def test_slow_attempt_times_out_per_attempt() -> None:
    calls = 0

    async def slow() -> str:
        nonlocal calls
        calls += 1
        await asyncio.sleep(5)
        return "late"

    async def no_sleep(_: float) -> None:
        return None

    with pytest.raises(ProviderError) as info:
        asyncio.run(call_with_retries("p", slow, timeout_s=0.01, max_retries=2, sleep=no_sleep))

    assert info.value.kind == "timeout"
    assert calls == 3


def test_factory_builds_configured_providers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTINEL_PROVIDER", "openai_compat")
    monkeypatch.setenv("SENTINEL_OPENAI_COMPAT_BASE_URL", "http://localhost:11434/v1")
    monkeypatch.setenv("SENTINEL_OPENAI_COMPAT_MODEL", "llama")
    assert isinstance(get_provider(Settings(_env_file=None)), OpenAICompatProvider)

    monkeypatch.setenv("SENTINEL_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", FAKE_KEY)
    assert isinstance(get_provider(Settings(_env_file=None)), GeminiProvider)


@pytest.mark.parametrize(
    ("env", "missing"),
    [
        ({"SENTINEL_PROVIDER": "gemini"}, "GEMINI_API_KEY"),
        ({"SENTINEL_PROVIDER": "openai_compat"}, "BASE_URL"),
    ],
)
def test_factory_fails_loudly_on_missing_config(
    monkeypatch: pytest.MonkeyPatch, env: dict[str, str], missing: str
) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)

    with pytest.raises(ValueError, match=missing):
        get_provider(Settings(_env_file=None))


def test_default_gemini_model_is_a_current_ga_model(monkeypatch: pytest.MonkeyPatch) -> None:
    # Google limits the 2.5 models to existing users and points new projects at the
    # 3.x Flash line; gemini-3.6-flash is GA (Gemini API changelog, July 21, 2026).
    monkeypatch.delenv("SENTINEL_GEMINI_MODEL", raising=False)
    settings = Settings(_env_file=None)

    assert settings.gemini_model == "gemini-3.6-flash"
    provider = get_provider(settings.model_copy(update={"gemini_api_key": SecretStr("k")}))
    assert isinstance(provider, GeminiProvider)
    assert provider.model == "gemini-3.6-flash"
