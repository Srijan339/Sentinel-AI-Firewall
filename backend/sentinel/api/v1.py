"""OpenAI-compatible gateway endpoint."""

from typing import Any

from fastapi import APIRouter, Request

from sentinel.api.deps import ServicesDep, Tenant
from sentinel.api.errors import request_id
from sentinel.gateway.chat import ChatRequest, run_chat

router = APIRouter(prefix="/v1", tags=["gateway"])


@router.post("/chat/completions")
async def chat_completions(
    body: ChatRequest, request: Request, tenant: Tenant, services: ServicesDep
) -> dict[str, Any]:
    return await run_chat(services, tenant, body, request_id(request))
