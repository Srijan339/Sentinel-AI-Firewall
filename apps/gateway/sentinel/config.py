"""Runtime configuration. Every secret comes from the environment, never from code.

Variables are named TOKENVEIL_<FIELD>. The old SENTINEL_<FIELD> names still work as
deprecated aliases: see `_LegacyNameCheck` for the rules.
"""

import warnings
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

from pydantic import AliasChoices, Field, SecretStr, field_validator
from pydantic.fields import FieldInfo
from pydantic_settings import (
    BaseSettings,
    DotEnvSettingsSource,
    EnvSettingsSource,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
)

from sentinel.auth.clientip import Network, parse_networks

ProviderName = Literal["mock", "gemini", "openai_compat"]
BACKEND_DIR = Path(__file__).resolve().parents[1]
PREFIX = "TOKENVEIL_"
LEGACY_PREFIX = "SENTINEL_"


class _LegacyNameCheck(PydanticBaseSettingsSource):
    """Adds no values. Within one source of variables (the process environment, or the
    .env files), checks each old SENTINEL_X name against its TOKENVEIL_X name:
    - both set to different values: startup error naming both variables;
    - old name set: FutureWarning naming it.
    Values are compared as raw strings and never appear in a message."""

    def __init__(
        self,
        settings_cls: type[BaseSettings],
        layers: list[tuple[str, Mapping[str, str | None]]],
        names: set[str],
    ) -> None:
        super().__init__(settings_cls)
        self._layers = layers
        self._names = names  # lower-case setting names without a prefix

    def get_field_value(self, field: FieldInfo, field_name: str) -> tuple[Any, str, bool]:
        return None, field_name, False  # pragma: no cover - __call__ adds nothing

    def __call__(self) -> dict[str, Any]:
        for where, env_vars in self._layers:
            for name in sorted(self._names):
                old = env_vars.get(LEGACY_PREFIX.lower() + name)
                if old is None:
                    continue
                new = env_vars.get(PREFIX.lower() + name)
                old_name, new_name = (LEGACY_PREFIX + name).upper(), (PREFIX + name).upper()
                if new is not None and new != old:
                    raise ValueError(
                        f"{new_name} and {old_name} are both set in {where} with different "
                        f"values; remove {old_name} (the old name)."
                    )
                warnings.warn(
                    f"{old_name} is deprecated; rename it to {new_name}.",
                    FutureWarning,
                    stacklevel=2,
                )
        return {}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix=PREFIX,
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
    # Standard DATABASE_URL (what hosting platforms set) first, then TOKENVEIL_DATABASE_URL,
    # then the deprecated SENTINEL_DATABASE_URL.
    database_url: str = Field(
        default=f"sqlite:///{(BACKEND_DIR / 'sentinel.db').as_posix()}",
        validation_alias=AliasChoices(
            "DATABASE_URL", PREFIX + "DATABASE_URL", LEGACY_PREFIX + "DATABASE_URL"
        ),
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

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        """Earlier sources win: TOKENVEIL_ before SENTINEL_ within each source, and the
        process environment before .env files, as before."""
        if not isinstance(env_settings, EnvSettingsSource) or not isinstance(
            dotenv_settings, DotEnvSettingsSource
        ):
            raise TypeError("unexpected pydantic-settings source types")
        legacy_env = EnvSettingsSource(settings_cls, env_prefix=LEGACY_PREFIX)
        # Same files as the default .env source, so Settings(_env_file=None) reads none.
        legacy_dotenv = DotEnvSettingsSource(
            settings_cls,
            env_file=dotenv_settings.env_file,
            env_file_encoding=dotenv_settings.env_file_encoding,
            env_prefix=LEGACY_PREFIX,
        )
        # Setting names read with a prefix, plus database_url (an alias of each name).
        names = {n for n, f in cls.model_fields.items() if f.validation_alias is None}
        names.add("database_url")
        check = _LegacyNameCheck(
            settings_cls,
            [
                ("the environment", env_settings.env_vars),
                (".env files", dotenv_settings.env_vars),
            ],
            names,
        )
        return (
            check,
            init_settings,
            env_settings,
            legacy_env,
            dotenv_settings,
            legacy_dotenv,
            file_secret_settings,
        )

    @property
    def store_audit_text(self) -> bool:
        """Text that no detector recognised stays in the redacted prompt, so production
        keeps none unless TOKENVEIL_AUDIT_STORE_TEXT=true says otherwise."""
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
