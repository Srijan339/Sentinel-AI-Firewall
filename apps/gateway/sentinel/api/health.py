from typing import Literal

from fastapi import APIRouter, Request
from pydantic import BaseModel

from sentinel import __version__
from sentinel.config import ProviderName, Settings

router = APIRouter(tags=["health"])


class HealthResponse(BaseModel):
    status: Literal["ok"]
    version: str
    provider: ProviderName


# HEAD too: uptime monitors often probe with it (the body is dropped for HEAD).
@router.api_route("/health", methods=["GET", "HEAD"])
def health(request: Request) -> HealthResponse:
    settings: Settings = request.app.state.settings
    return HealthResponse(status="ok", version=__version__, provider=settings.resolved_provider)
