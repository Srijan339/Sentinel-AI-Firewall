from collections.abc import Sequence

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from sentinel import __version__
from sentinel.api import admin, auth, demo, health, v1
from sentinel.api.errors import EdgeMiddleware, install_error_handlers
from sentinel.config import Settings, get_settings
from sentinel.detectors.base import Detector
from sentinel.providers.base import LLMProvider
from sentinel.services import build_services


def create_app(
    settings: Settings | None = None,
    *,
    provider: LLMProvider | None = None,
    detectors: Sequence[Detector] | None = None,
) -> FastAPI:
    """Build the app. `provider` and `detectors` are injectable for tests."""
    settings = settings or get_settings()

    app = FastAPI(title="Sentinel-AI", version=__version__)
    app.state.settings = settings
    app.state.sentinel = build_services(settings, provider=provider, detectors=detectors)

    install_error_handlers(app)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_methods=["GET", "POST", "PUT", "DELETE"],
        allow_headers=["Authorization", "Content-Type"],
        expose_headers=["X-Request-ID", "Retry-After"],
    )
    # Added last, so it runs first: request id and the body size limit apply to all.
    app.add_middleware(EdgeMiddleware, max_body_bytes=settings.max_request_bytes)
    app.include_router(health.router)
    app.include_router(v1.router)
    app.include_router(auth.router)
    app.include_router(admin.router)
    app.include_router(demo.router)
    return app


_app: FastAPI | None = None


def __getattr__(name: str) -> FastAPI:
    """`sentinel.main:app` for uvicorn, built on first access (PEP 562) so importing
    this module (e.g. in tests) has no side effects such as creating a database."""
    global _app
    if name != "app":
        raise AttributeError(name)
    if _app is None:
        _app = create_app()
    return _app
