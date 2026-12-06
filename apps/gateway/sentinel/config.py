"""Runtime configuration. Every secret comes from the environment, never from code."""

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import AliasChoices, Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from sentinel.auth.clientip import Network, parse_networks

ProviderName = Literal["mock", "gemini", "openai_compat"]
BACKEND_DIR = Path(__file__).resolve().parents[1]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SENTINEL_",
        # Repo-root .env first, then apps/gateway/.env; later files win.
        env_file=("../../.env", ".env"),
        env_file_encoding="utf-8",
        env_ignore_empty=True,
        extra="ignore",
    )

    env: Literal["development", "production", "test"] = "development"

    # ---- Providers ------------------------------------------------------------------
    # "auto" picks Gemini when GEMINI_API_KEY is set, otherwise the offline mock.
    provider: Literal["auto", "mock", "gemini", "openai_compat"] = "auto"
    # Standard, unprefixed name so it matches Google's docs and hosting dashboards.
    gemini_api_key: SecretStr | None = Field(default=None, validation_alias="GEMINI_API_KEY")
    gemini_model: str = "gemini-3.6-flash"
    openai_compat_base_url: str | None = None  # e.g. https://api.openai.com/v1
    openai_compat_api_key: SecretStr | None = None
    openai_compat_model: str | None = None
    provider_timeout_s: float = Field(default=30.0, gt=0)
    provider_max_retries: int = Field(default=2, ge=0, le=5)
    # Pass the request's "model" to the provider. Off: the configured model is always
    # used, so tenants cannot pick a more expensive model.
    allow_model_override: bool = False

    # ---- Gateway ----------------------------------------------------------------------
    # Admin key for /api/*. Unset means the admin API is disabled (503), never open.
    admin_api_key: SecretStr | None = None
    # Dashboard login: scrypt hash of the admin password (scripts/hash_password.py).
    # Unset: no browser login; the admin key (for scripts) still works.
    admin_password_hash: SecretStr | None = None
    session_idle_minutes: int = Field(default=30, ge=1, le=24 * 60)
    session_max_hours: int = Field(default=8, ge=1, le=24 * 7)
    # Secure cookie with the __Host- prefix. Unset: on in production, off elsewhere
    # (local development runs over plain http).
    session_cookie_secure: bool | None = None
    login_rate_limit_per_minute: int = Field(default=5, gt=0)
    login_rate_limit_burst: int = Field(default=5, gt=0)
    # Public demo: anonymous read-only dashboard access, rate-limited per client.
    # Writes (PUT /api/policies) always need an admin session or the admin key.
    demo_mode: bool = False
    demo_rate_limit_per_minute: int = Field(default=60, gt=0)
    demo_rate_limit_burst: int = Field(default=30, gt=0)
    # Reverse proxies (addresses or CIDRs) whose X-Forwarded-For is believed when
    # working out the client address for rate limits. Empty: the socket peer is used.
    trusted_proxies: list[str] = []
    # Largest accepted request body; larger bodies get 413 before any parsing.
    max_request_bytes: int = Field(default=256 * 1024, gt=0)
    # Token bucket per tenant API key: sustained rate and burst size.
    rate_limit_per_minute: int = Field(default=60, gt=0)
    rate_limit_burst: int = Field(default=20, gt=0)
    # Active policy: a file name in policies/ (without .yaml).
    policy: str = Field(default="default", pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")
    policies_dir: Path = BACKEND_DIR / "policies"

    # ---- Audit store --------------------------------------------------------------------
    # Standard DATABASE_URL (what hosting platforms set) or SENTINEL_DATABASE_URL.
    database_url: str = Field(
        default=f"sqlite:///{(BACKEND_DIR / 'sentinel.db').as_posix()}",
        validation_alias=AliasChoices("DATABASE_URL", "SENTINEL_DATABASE_URL"),
    )
    # Salt for the prompt hash in the audit log. Required in production; in development
    # a random per-process salt is used (hashes then don't match across restarts).
    audit_salt: SecretStr | None = None
    # Store the redacted prompt text (every detected value replaced by a token).
    # Unset: off in production, on elsewhere. See `store_audit_text`.
    audit_store_text: bool | None = None
    audit_text_max_chars: int = Field(default=2000, ge=0)

    # Built frontend (apps/console/dist) served at "/" from the same origin as the API.
    # Unset: API only (development uses the Vite dev server instead).
    static_dir: Path | None = None

    # Origins allowed to call the API from a browser.
    cors_origins: list[str] = ["http://localhost:5173"]

    # Optional detection layers, both off by default (see CLAUDE.md, "Detection design").
    enable_ner: bool = False
    enable_llm_judge: bool = False

    @property
    def store_audit_text(self) -> bool:
        """Text that no detector recognised stays in the redacted prompt, so production
        keeps none unless SENTINEL_AUDIT_STORE_TEXT=true says otherwise."""
        if self.audit_store_text is not None:
            return self.audit_store_text
        return self.env != "production"

    @field_validator("trusted_proxies")
    @classmethod
    def _valid_networks(cls, value: list[str]) -> list[str]:
        parse_networks(value)  # raises ValueError -> a validation error at startup
        return value

    @property
    def trusted_proxy_networks(self) -> list[Network]:
        return parse_networks(self.trusted_proxies)

    @property
    def secure_cookies(self) -> bool:
        if self.session_cookie_secure is not None:
            return self.session_cookie_secure
        return self.env == "production"

    @property
    def resolved_provider(self) -> ProviderName:
        if self.provider != "auto":
            return self.provider
        return "gemini" if self.gemini_api_key is not None else "mock"


@lru_cache
def get_settings() -> Settings:
    return Settings()
