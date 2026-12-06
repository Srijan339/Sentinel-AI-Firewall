"""Error responses and the outermost middleware.

Every error uses the OpenAI shape {"error": {"message", "type", "code"}}. No error
ever carries a stack trace, a key or the request's content: validation errors are
stripped of the offending input, unexpected exceptions become a generic 500 and
are logged by type name only.
"""

import logging
import uuid
from time import perf_counter
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

log = logging.getLogger("tokenveil")


class ApiError(Exception):
    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        *,
        type_: str = "invalid_request_error",
        headers: dict[str, str] | None = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(code)
        self.status = status
        self.code = code
        self.message = message
        self.type = type_
        self.headers = headers or {}
        self.extra = extra or {}


def error_body(code: str, message: str, type_: str) -> dict[str, Any]:
    return {"error": {"message": message, "type": type_, "code": code}}


def error_response(error: ApiError) -> JSONResponse:
    return JSONResponse(
        {**error_body(error.code, error.message, error.type), **error.extra},
        status_code=error.status,
        headers=error.headers,
    )


def request_id(request: Request) -> str:
    rid: str = getattr(request.state, "request_id", "") or uuid.uuid4().hex
    return rid


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    async def _api_error(_: Request, exc: ApiError) -> JSONResponse:
        return error_response(exc)

    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, exc: RequestValidationError) -> JSONResponse:
        # Pydantic errors include the offending input ("input", "ctx"): never echo it.
        details = [
            {
                "loc": [p for p in e.get("loc", ()) if isinstance(p, int) or len(str(p)) <= 64],
                "msg": e.get("msg", "invalid"),
                "type": e.get("type", "value_error"),
            }
            for e in exc.errors()
        ]
        body = error_body(
            "invalid_request", "The request body is invalid.", "invalid_request_error"
        )
        body["error"]["details"] = details
        return JSONResponse(body, status_code=422)

    @app.exception_handler(StarletteHTTPException)
    async def _http(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, "http_error")
        return JSONResponse(
            error_body(code, str(exc.detail), "invalid_request_error"),
            status_code=exc.status_code,
            headers=getattr(exc, "headers", None),
        )

    @app.exception_handler(Exception)
    async def _unexpected(request: Request, exc: Exception) -> JSONResponse:
        # Type name only: exception messages can contain request content.
        log.error("unhandled error request_id=%s error=%s", request_id(request), type(exc).__name__)
        return JSONResponse(
            error_body("internal_error", "Internal server error.", "server_error"),
            status_code=500,
        )


class EdgeMiddleware:
    """Request id, body size limit (413 before any parsing) and an access log line
    with method, path, status and duration only."""

    def __init__(self, app: ASGIApp, *, max_body_bytes: int) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        rid = uuid.uuid4().hex
        scope.setdefault("state", {})["request_id"] = rid
        started = perf_counter()
        status = 500

        async def send_with_id(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                message["headers"] = [*message.get("headers", []), (b"x-request-id", rid.encode())]
            await send(message)

        try:
            body = await self._read_body(scope, receive)
            if body is None:
                await self._too_large(scope, receive, send_with_id)
                return

            replayed = False

            async def replay() -> Message:
                nonlocal replayed
                if not replayed:
                    replayed = True
                    return {"type": "http.request", "body": body, "more_body": False}
                return await receive()

            await self.app(scope, replay, send_with_id)
        finally:
            log.info(
                "request request_id=%s method=%s path=%s status=%s ms=%.1f",
                rid,
                scope.get("method"),
                scope.get("path"),
                status,
                (perf_counter() - started) * 1000,
            )

    async def _read_body(self, scope: Scope, receive: Receive) -> bytes | None:
        """The whole body, or None when it exceeds the limit."""
        for name, value in scope.get("headers", []):
            if name == b"content-length":
                try:
                    if int(value) > self.max_body_bytes:
                        return None
                except ValueError:
                    return None
        chunks: list[bytes] = []
        size = 0
        while True:
            message = await receive()
            if message["type"] != "http.request":
                break
            chunk = message.get("body", b"")
            size += len(chunk)
            if size > self.max_body_bytes:
                return None
            chunks.append(chunk)
            if not message.get("more_body", False):
                break
        return b"".join(chunks)

    async def _too_large(self, scope: Scope, receive: Receive, send: Send) -> None:
        body = error_body(
            "request_too_large",
            f"Request body exceeds the limit of {self.max_body_bytes} bytes.",
            "invalid_request_error",
        )
        response = JSONResponse(body, status_code=413, headers={"Connection": "close"})
        await response(scope, receive, send)
