"""OpenAI-compatible gateway endpoint."""

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import StreamingResponse

from sentinel.api.deps import ServicesDep, Tenant
from sentinel.api.errors import request_id
from sentinel.gateway.chat import ChatRequest, run_chat
from sentinel.gateway.streaming import sse_events

router = APIRouter(prefix="/v1", tags=["gateway"])


@router.post("/chat/completions", response_model=None)
async def chat_completions(
    body: ChatRequest, request: Request, tenant: Tenant, services: ServicesDep
) -> dict[str, Any] | StreamingResponse:
    # The full flow (scan, provider, outbound scan, restore) always completes first;
    # errors are therefore plain JSON even when stream=true.
    completion = await run_chat(services, tenant, body, request_id(request))
    if not body.stream:
        return completion
    return StreamingResponse(
        sse_events(completion),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
