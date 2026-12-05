"""Authentication and per-key rate limiting, as FastAPI dependencies."""

import hashlib
import hmac
import math
from typing import Annotated

from fastapi import Depends, Request

from sentinel.api.errors import ApiError
from sentinel.auth.keys import Principal
from sentinel.services import Services


def get_services(request: Request) -> Services:
    services: Services = request.app.state.sentinel
    return services


ServicesDep = Annotated[Services, Depends(get_services)]


def _bearer(request: Request) -> str | None:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    token = token.strip()
    return token if scheme.lower() == "bearer" and token else None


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
        raise ApiError(
            429,
            "rate_limit_exceeded",
            "Rate limit exceeded for this API key.",
            type_="rate_limit_error",
            headers={"Retry-After": str(max(1, math.ceil(decision.retry_after_s)))},
        )
    request.state.tenant = principal.tenant
    return principal


def require_admin(request: Request, services: ServicesDep) -> None:
    configured = services.settings.admin_api_key
    if configured is None:
        raise ApiError(
            503,
            "admin_api_disabled",
            "The admin API is disabled: set SENTINEL_ADMIN_API_KEY.",
            type_="server_error",
        )
    token = _bearer(request) or ""
    # Compare fixed-length digests so the comparison time does not depend on length.
    expected = hashlib.sha256(configured.get_secret_value().encode()).digest()
    if not hmac.compare_digest(hashlib.sha256(token.encode()).digest(), expected):
        raise ApiError(
            401,
            "invalid_admin_key",
            "Missing or invalid admin key.",
            type_="authentication_error",
            headers={"WWW-Authenticate": "Bearer"},
        )


Tenant = Annotated[Principal, Depends(require_tenant)]
