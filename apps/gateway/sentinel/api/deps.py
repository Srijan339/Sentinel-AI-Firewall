"""Authentication and rate limiting, as FastAPI dependencies.

Three kinds of caller:
- tenants, on /v1, with a hashed API key (Bearer);
- admins, on /api, with the admin key (Bearer; for scripts) or a dashboard session
  cookie (httpOnly, SameSite=Strict). Unsafe methods with a session also need the
  CSRF token and a same-origin request;
- anonymous demo visitors, on /api read routes only, when TOKENVEIL_DEMO_MODE is on.
"""

import hashlib
import hmac
import math
from dataclasses import dataclass
from typing import Annotated, Literal
from urllib.parse import urlsplit

from fastapi import Depends, Request

from sentinel.api.errors import ApiError
from sentinel.auth.clientip import resolve_client_ip
from sentinel.auth.keys import Principal
from sentinel.auth.ratelimit import RateDecision
from sentinel.auth.sessions import csrf_matches
from sentinel.config import Settings
from sentinel.services import Services

CSRF_HEADER = "x-csrf-token"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def get_services(request: Request) -> Services:
    services: Services = request.app.state.sentinel
    return services


ServicesDep = Annotated[Services, Depends(get_services)]


def session_cookie_name(settings: Settings) -> str:
    # The __Host- prefix makes the browser refuse the cookie unless it is Secure,
    # host-only and Path=/; it needs https, so plain-http development uses a plain name.
    return "__Host-sentinel_session" if settings.secure_cookies else "sentinel_session"


def client_ip(request: Request, services: Services) -> str:
    """The client address for rate limits; see sentinel.auth.clientip."""
    peer = request.client.host if request.client else "unknown"
    forwarded = request.headers.getlist("x-forwarded-for")
    return resolve_client_ip(peer, forwarded, services.trusted_proxies)


def _bearer(request: Request) -> str | None:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    token = token.strip()
    return token if scheme.lower() == "bearer" and token else None


def rate_limited(decision: RateDecision, message: str) -> ApiError:
    return ApiError(
        429,
        "rate_limit_exceeded",
        message,
        type_="rate_limit_error",
        headers={"Retry-After": str(max(1, math.ceil(decision.retry_after_s)))},
    )


# ---- Tenants (/v1) --------------------------------------------------------------------------


def require_tenant(request: Request, services: ServicesDep) -> Principal:
    token = _bearer(request)
    principal = services.keys.verify(token) if token else None
    if principal is None:
        raise ApiError(
            401,
            "invalid_api_key",
            "Missing or invalid API key.",
            type_="authentication_error",
            headers={"WWW-Authenticate": "Bearer"},
        )
    decision = services.limiter.check(principal.key_id)
    if not decision.allowed:
        raise rate_limited(decision, "Rate limit exceeded for this API key.")
    request.state.tenant = principal.tenant
    return principal


# ---- Dashboard and admin (/api) ---------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Caller:
    role: Literal["admin", "demo"]
    actor: str  # "admin-key", "session:<hash prefix>" or "demo"; never a secret

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"


def same_origin(request: Request, settings: Settings) -> bool:
    """Fetch metadata and Origin, when the browser sends them, must say same-origin.
    Non-browser clients send neither; they still need the CSRF token."""
    site = request.headers.get("sec-fetch-site")
    if site is not None and site not in ("same-origin", "none"):
        return False
    origin = request.headers.get("origin")
    if origin is None:
        return True
    if origin.rstrip("/") in {o.rstrip("/") for o in settings.cors_origins}:
        return True
    return urlsplit(origin).netloc == request.headers.get("host", "")


def _csrf_failed() -> ApiError:
    return ApiError(403, "csrf_failed", "Missing or invalid CSRF token.", type_="permission_error")


def _admin_key_matches(services: Services, token: str) -> bool:
    configured = services.settings.admin_api_key
    if configured is None:
        return False
    # Compare fixed-length digests so the comparison time does not depend on length.
    expected = hashlib.sha256(configured.get_secret_value().encode()).digest()
    return hmac.compare_digest(hashlib.sha256(token.encode()).digest(), expected)


def authenticate(request: Request, services: Services) -> Caller | None:
    """The admin behind this request, if any. A wrong admin key is an error, never a
    silent fallback to anonymous access."""
    token = _bearer(request)
    if token is not None:
        if _admin_key_matches(services, token):
            return Caller("admin", "admin-key")
        raise ApiError(
            401,
            "invalid_admin_key",
            "Missing or invalid admin key.",
            type_="authentication_error",
            headers={"WWW-Authenticate": "Bearer"},
        )
    session_id = request.cookies.get(session_cookie_name(services.settings))
    if not session_id:
        return None
    session = services.sessions.get(session_id)
    if session is None:
        return None
    if request.method not in SAFE_METHODS:
        if not same_origin(request, services.settings):
            raise _csrf_failed()
        if not csrf_matches(session_id, request.headers.get(CSRF_HEADER, "")):
            raise _csrf_failed()
    return Caller("admin", f"session:{session.tag}")


def _auth_configured(settings: Settings) -> bool:
    return settings.admin_api_key is not None or settings.admin_password_hash is not None


def _unauthenticated(settings: Settings) -> ApiError:
    if not _auth_configured(settings) and not settings.demo_mode:
        return ApiError(
            503,
            "admin_api_disabled",
            "The admin API is disabled: set TOKENVEIL_ADMIN_API_KEY or "
            "TOKENVEIL_ADMIN_PASSWORD_HASH.",
            type_="server_error",
        )
    return ApiError(
        401,
        "authentication_required",
        "Sign in, or use the admin key.",
        type_="authentication_error",
    )


def require_admin(request: Request, services: ServicesDep) -> Caller:
    if not _auth_configured(services.settings) and not services.settings.demo_mode:
        raise _unauthenticated(services.settings)
    caller = authenticate(request, services)
    if caller is None:
        raise _unauthenticated(services.settings)
    return caller


def require_reader(request: Request, services: ServicesDep) -> Caller:
    """Admins, or anonymous visitors when demo mode is on (rate-limited per client)."""
    settings = services.settings
    if not _auth_configured(settings) and not settings.demo_mode:
        raise _unauthenticated(settings)
    caller = authenticate(request, services)
    if caller is not None:
        return caller
    if not settings.demo_mode:
        raise _unauthenticated(settings)
    decision = services.demo_limiter.check(client_ip(request, services))
    if not decision.allowed:
        raise rate_limited(decision, "Demo rate limit exceeded; try again shortly.")
    return Caller("demo", "demo")


Tenant = Annotated[Principal, Depends(require_tenant)]
Admin = Annotated[Caller, Depends(require_admin)]
Reader = Annotated[Caller, Depends(require_reader)]
