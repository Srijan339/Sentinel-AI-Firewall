"""Everything a request needs, built once per app: settings, DB, keys, limiter,
provider, detectors and the hot-reloadable active policy."""

import logging
import re
import secrets
import threading
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from pydantic import SecretStr
from tokenveil.detectors.base import Detector
from tokenveil.detectors.injection import NAME as INJECTION_DETECTOR
from tokenveil.detectors.registry import default_detectors
from tokenveil.engine.policy import Policy, PolicyError, load_policy

from sentinel.auth.clientip import Network
from sentinel.auth.keys import KeyStore
from sentinel.auth.passwords import is_valid_hash
from sentinel.auth.ratelimit import RateLimiter
from sentinel.auth.sessions import SessionStore
from sentinel.config import Settings
from sentinel.providers import get_provider
from sentinel.providers.base import LLMProvider
from sentinel.providers.mock import MockProvider
from sentinel.store.db import Database

log = logging.getLogger("tokenveil")

POLICY_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")


def detectors_for(settings: Settings) -> list[Detector]:
    """The core's default detector list, with the optional layers set from settings."""
    return default_detectors(
        enable_ner=settings.enable_ner, enable_llm_judge=settings.enable_llm_judge
    )


@dataclass(frozen=True, slots=True)
class ActivePolicy:
    policy: Policy
    yaml: str
    source: str  # "file" | "yaml"


class PolicyHolder:
    """The active policy. Swapped atomically; in-flight requests keep the one they read."""

    def __init__(self, active: ActivePolicy) -> None:
        self._active = active
        self._lock = threading.Lock()

    def current(self) -> ActivePolicy:
        return self._active

    def set(self, active: ActivePolicy) -> None:
        with self._lock:
            self._active = active


class PolicyLibrary:
    """Built-in policy files. Only plain names are accepted, never paths."""

    def __init__(self, directory: Path) -> None:
        self._dir = directory

    def names(self) -> list[str]:
        return sorted(p.stem for p in self._dir.glob("*.yaml") if POLICY_NAME_RE.match(p.stem))

    def load(self, name: str) -> ActivePolicy:
        if not POLICY_NAME_RE.match(name) or name not in self.names():
            raise PolicyError(f"unknown policy: {name[:64]!r}")
        path = self._dir / f"{name}.yaml"
        return ActivePolicy(load_policy(path), path.read_text(encoding="utf-8"), "file")


@dataclass(frozen=True, slots=True)
class Services:
    settings: Settings
    db: Database
    keys: KeyStore
    limiter: RateLimiter
    provider: LLMProvider
    # All detectors, for user and assistant messages.
    detectors: tuple[Detector, ...]
    # Data detectors only: for the tenant's own system prompt and for LLM replies,
    # where instruction-like text is expected rather than an attack.
    data_detectors: tuple[Detector, ...]
    policies: PolicyHolder
    library: PolicyLibrary
    audit_salt: SecretStr
    sessions: SessionStore
    login_limiter: RateLimiter  # per client IP
    demo_limiter: RateLimiter  # per client IP, anonymous demo access
    trusted_proxies: tuple[Network, ...]
    # The public demo endpoint always uses the offline mock, never a real LLM.
    demo_provider: LLMProvider


def build_services(
    settings: Settings,
    *,
    provider: LLMProvider | None = None,
    detectors: Sequence[Detector] | None = None,
) -> Services:
    _check_password_hash(settings)
    db = Database(settings.database_url)
    db.create_all()
    all_detectors = tuple(detectors if detectors is not None else detectors_for(settings))
    library = PolicyLibrary(settings.policies_dir)
    return Services(
        settings=settings,
        db=db,
        keys=KeyStore(db),
        limiter=RateLimiter(
            per_minute=settings.rate_limit_per_minute, burst=settings.rate_limit_burst
        ),
        provider=provider or get_provider(settings),
        detectors=all_detectors,
        data_detectors=tuple(d for d in all_detectors if d.name != INJECTION_DETECTOR),
        policies=PolicyHolder(library.load(settings.policy)),
        library=library,
        audit_salt=_audit_salt(settings),
        sessions=SessionStore(
            db,
            idle_s=settings.session_idle_minutes * 60,
            absolute_s=settings.session_max_hours * 3600,
        ),
        login_limiter=RateLimiter(
            per_minute=settings.login_rate_limit_per_minute,
            burst=settings.login_rate_limit_burst,
        ),
        demo_limiter=RateLimiter(
            per_minute=settings.demo_rate_limit_per_minute, burst=settings.demo_rate_limit_burst
        ),
        trusted_proxies=tuple(settings.trusted_proxy_networks),
        demo_provider=MockProvider(),
    )


def _check_password_hash(settings: Settings) -> None:
    configured = settings.admin_password_hash
    if configured is None and settings.env == "production":
        # A public deployment always gets a real admin login, never a missing one.
        raise ValueError(
            "TOKENVEIL_ADMIN_PASSWORD_HASH (formerly SENTINEL_ADMIN_PASSWORD_HASH) is required "
            "when TOKENVEIL_ENV=production; "
            "create one with scripts/hash_password.py"
        )
    if configured is not None and not is_valid_hash(configured.get_secret_value()):
        # Fail at startup rather than silently disabling login.
        raise ValueError(
            "TOKENVEIL_ADMIN_PASSWORD_HASH (formerly SENTINEL_ADMIN_PASSWORD_HASH) is not a valid "
            "scrypt hash; "
            "create one with scripts/hash_password.py"
        )


def _audit_salt(settings: Settings) -> SecretStr:
    if settings.audit_salt is not None:
        return settings.audit_salt
    if settings.env == "production":
        raise ValueError(
            "TOKENVEIL_AUDIT_SALT (formerly SENTINEL_AUDIT_SALT) is required when "
            "TOKENVEIL_ENV=production"
        )
    log.warning("TOKENVEIL_AUDIT_SALT not set: using a random per-process salt")
    return SecretStr(secrets.token_hex(32))
