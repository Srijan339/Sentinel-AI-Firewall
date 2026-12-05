from sentinel.config import Settings
from sentinel.providers.base import LLMProvider
from sentinel.providers.mock import MockProvider


def get_provider(settings: Settings) -> LLMProvider:
    name = settings.resolved_provider
    if name == "mock":
        return MockProvider()
    # Fail loudly rather than silently falling back to the mock.
    raise NotImplementedError(f"Provider '{name}' is not implemented yet (Phase C).")
