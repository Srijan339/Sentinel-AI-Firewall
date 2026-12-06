from collections.abc import Sequence

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from tokenveil.detectors.base import Detector

from sentinel import __version__
from sentinel.api import admin, auth, demo, health, v1
from sentinel.api.errors import EdgeMiddleware, install_error_handlers
from sentinel.api.security import SecurityHeadersMiddleware
from sentinel.config import Settings, get_settings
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

    production = settings.env == "production"
    static_dir = settings.static_dir
    if static_dir is not None and not (static_dir / "index.html").is_file():
        raise ValueError(
            f"TOKENVEIL_STATIC_DIR (formerly SENTINEL_STATIC_DIR) has no index.html: {static_dir}"
        )

    # No interactive API docs on a public deployment.
    docs = {} if not production else {"docs_url": None, "redoc_url": None, "openapi_url": None}
    app = FastAPI(title="TokenVeil", version=__version__, **docs)  # type: ignore[arg-type]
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
    # Request id and the body size limit apply to everything inside this layer.
    app.add_middleware(EdgeMiddleware, max_body_bytes=settings.max_request_bytes)
    # Added last, so it is the outermost layer: even responses EdgeMiddleware sends
    # itself (413 for an oversized body) get the security headers.
    app.add_middleware(SecurityHeadersMiddleware, hsts=production)
    app.include_router(health.router)
    app.include_router(v1.router)
    app.include_router(auth.router)
    app.include_router(admin.router)
    app.include_router(demo.router)
    if static_dir is not None:
        # Mounted after the routers, so every API route takes precedence.
        app.mount("/", StaticFiles(directory=static_dir, html=True), name="frontend")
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
