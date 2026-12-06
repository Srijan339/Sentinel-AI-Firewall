from sentinel.config import Settings
from sentinel.providers.base import LLMProvider
from sentinel.providers.mock import MockProvider


def get_provider(settings: Settings) -> LLMProvider:
    """Build the configured provider. Missing configuration fails loudly at startup;
    there is never a silent fallback to the mock."""
    name = settings.resolved_provider
    if name == "mock":
        return MockProvider()
    if name == "gemini":
        if settings.gemini_api_key is None:
            raise ValueError("TOKENVEIL_PROVIDER=gemini needs GEMINI_API_KEY")
        from sentinel.providers.gemini import GeminiProvider

        return GeminiProvider(
            api_key=settings.gemini_api_key,
            model=settings.gemini_model,
            timeout_s=settings.provider_timeout_s,
            max_retries=settings.provider_max_retries,
        )
    if name == "openai_compat":
        if not settings.openai_compat_base_url or not settings.openai_compat_model:
            raise ValueError(
                "TOKENVEIL_PROVIDER=openai_compat needs TOKENVEIL_OPENAI_COMPAT_BASE_URL "
                "and TOKENVEIL_OPENAI_COMPAT_MODEL"
            )
        from sentinel.providers.openai_compat import OpenAICompatProvider

        return OpenAICompatProvider(
            base_url=settings.openai_compat_base_url,
            api_key=settings.openai_compat_api_key,
            model=settings.openai_compat_model,
            timeout_s=settings.provider_timeout_s,
            max_retries=settings.provider_max_retries,
        )
    raise ValueError(f"unknown provider {name!r}")  # pragma: no cover - Literal-checked
