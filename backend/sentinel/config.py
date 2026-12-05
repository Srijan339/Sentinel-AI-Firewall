"""Runtime configuration. Every secret comes from the environment, never from code."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

ProviderName = Literal["mock", "gemini", "openai_compat"]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SENTINEL_",
        # Repo-root .env first, then backend/.env; later files win.
        env_file=("../.env", ".env"),
        env_file_encoding="utf-8",
        env_ignore_empty=True,
        extra="ignore",
    )

    env: Literal["development", "production", "test"] = "development"

    # "auto" picks Gemini when GEMINI_API_KEY is set, otherwise the offline mock.
    provider: Literal["auto", "mock", "gemini", "openai_compat"] = "auto"
    # Standard, unprefixed name so it matches Google's docs and hosting dashboards.
    gemini_api_key: SecretStr | None = Field(default=None, validation_alias="GEMINI_API_KEY")

    # Origins allowed to call the API from a browser.
    cors_origins: list[str] = ["http://localhost:5173"]

    # Optional detection layers, both off by default (see CLAUDE.md, "Detection design").
    enable_ner: bool = False
    enable_llm_judge: bool = False

    @property
    def resolved_provider(self) -> ProviderName:
        if self.provider != "auto":
            return self.provider
        return "gemini" if self.gemini_api_key is not None else "mock"


@lru_cache
def get_settings() -> Settings:
    return Settings()
