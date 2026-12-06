"""Dashboard login, logout and session state (/api/auth/*)."""

import logging
from typing import Any

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from sentinel.api.deps import (
    CSRF_HEADER,
    ServicesDep,
    authenticate,
    client_ip,
    rate_limited,
    same_origin,
    session_cookie_name,
)
from sentinel.api.errors import ApiError
from sentinel.auth.passwords import verify_password
from sentinel.auth.sessions import csrf_matches, csrf_token
from sentinel.services import Services
from sentinel.store.models import AuthEvent

log = logging.getLogger("tokenveil")
router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginRequest(BaseModel):
    password: str = Field(min_length=1, max_length=1024)


def record_auth_event(
    services: Services, event: str, actor: str, detail: str | None = None
) -> None:
    with services.db.session() as s:
        s.add(AuthEvent(event=event, actor=actor, detail=detail))


def _forbidden_origin() -> ApiError:
    return ApiError(403, "csrf_failed", "Cross-origin request refused.", type_="permission_error")


@router.post("/login")
async def login(body: LoginRequest, request: Request, services: ServicesDep) -> Response:
    settings = services.settings
    configured = settings.admin_password_hash
    if configured is None:
        raise ApiError(
            503,
            "login_disabled",
            "Dashboard login is disabled: set TOKENVEIL_ADMIN_PASSWORD_HASH.",
            type_="server_error",
        )
    if not same_origin(request, settings):
        raise _forbidden_origin()
    decision = services.login_limiter.check(client_ip(request, services))
    if not decision.allowed:
        raise rate_limited(decision, "Too many sign-in attempts; try again shortly.")

    # scrypt is deliberately slow: keep it off the event loop.
    ok = await run_in_threadpool(verify_password, body.password, configured.get_secret_value())
    if not ok:
        await run_in_threadpool(record_auth_event, services, "login_failed", "anonymous")
        log.warning("dashboard login failed")
        raise ApiError(
            401, "invalid_credentials", "Invalid credentials.", type_="authentication_error"
        )

    cookie = session_cookie_name(settings)
    old = request.cookies.get(cookie)
    if old:
        services.sessions.delete(old)  # a login never reuses an earlier session id
    session_id = services.sessions.create("admin")
    session = services.sessions.get(session_id)
    assert session is not None  # noqa: S101 - just created
    await run_in_threadpool(record_auth_event, services, "login", f"session:{session.tag}")
    log.info("dashboard login session=%s", session.tag)

    response = JSONResponse(
        {
            "authenticated": True,
            "role": "admin",
            "csrf_token": csrf_token(session_id),
            "expires_at": int(session.expires_at),
        }
    )
    response.set_cookie(
        cookie,
        session_id,
        max_age=settings.session_max_hours * 3600,
        path="/",
        secure=settings.secure_cookies,
        httponly=True,
        samesite="strict",
    )
    return response


@router.post("/logout", status_code=204)
def logout(request: Request, services: ServicesDep) -> Response:
    settings = services.settings
    cookie = session_cookie_name(settings)
    session_id = request.cookies.get(cookie)
    session = services.sessions.get(session_id) if session_id else None
    if session_id and session is not None:
        if not same_origin(request, settings):
            raise _forbidden_origin()
        if not csrf_matches(session_id, request.headers.get(CSRF_HEADER, "")):
            raise ApiError(
                403, "csrf_failed", "Missing or invalid CSRF token.", type_="permission_error"
            )
        services.sessions.delete(session_id)
        record_auth_event(services, "logout", f"session:{session.tag}")
    response = Response(status_code=204)
    response.delete_cookie(
        cookie, path="/", secure=settings.secure_cookies, httponly=True, samesite="strict"
    )
    return response


@router.get("/session")
def session_state(request: Request, services: ServicesDep) -> dict[str, Any]:
    settings = services.settings
    session_id = request.cookies.get(session_cookie_name(settings))
    caller = None
    if _bearer_free(request):
        caller = authenticate(request, services)
    authenticated = caller is not None and caller.actor.startswith("session:")
    role = "admin" if authenticated else ("demo" if settings.demo_mode else None)
    return {
        "authenticated": authenticated,
        "role": role,
        "csrf_token": csrf_token(session_id) if authenticated and session_id else None,
        "demo_mode": settings.demo_mode,
        "login_enabled": settings.admin_password_hash is not None,
    }


def _bearer_free(request: Request) -> bool:
    # The session endpoint describes the browser's cookie session only.
    return "authorization" not in request.headers
