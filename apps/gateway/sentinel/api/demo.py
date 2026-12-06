"""Public demo endpoint (/api/demo/*) for the Playground and the Red-Team Arena.

Exists only when TOKENVEIL_DEMO_MODE is on. It runs the full gateway pipeline with
the offline mock LLM (never a real provider, so a public page cannot spend API
credit), needs no tenant key, is rate-limited per client and never stores text.
A request the policy blocks is answered with 200 and finish_reason "content_filter"
(the gateway's /v1 endpoint answers 400), since here a block is a result to show.
"""

import time
from typing import Any

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, model_validator

from sentinel.api.deps import Reader, ServicesDep
from sentinel.api.errors import ApiError, request_id
from sentinel.auth.keys import Principal
from sentinel.gateway.chat import ChatRequest, InMessage, run_chat
from sentinel.services import Services

MAX_MESSAGE_CHARS = 20_000
DEMO_PRINCIPAL = Principal(tenant="demo", key_id="demo")


def require_demo_mode(request: Request) -> None:
    services: Services = request.app.state.sentinel
    if not services.settings.demo_mode:
        raise ApiError(404, "demo_disabled", "The demo endpoints are not enabled.")


router = APIRouter(prefix="/api/demo", tags=["demo"], dependencies=[Depends(require_demo_mode)])


class DemoChatRequest(BaseModel):
    """Messages only: model, stream and sampling fields are ignored."""

    model_config = ConfigDict(extra="ignore")
    messages: list[InMessage] = Field(min_length=1, max_length=32)

    @model_validator(mode="after")
    def _bounded(self) -> "DemoChatRequest":
        if any(len(m.text) > MAX_MESSAGE_CHARS for m in self.messages):
            raise ValueError(f"each message is limited to {MAX_MESSAGE_CHARS} characters")
        return self


@router.post("/chat")
async def demo_chat(
    body: DemoChatRequest, request: Request, services: ServicesDep, _: Reader
) -> dict[str, Any]:
    req = ChatRequest(model="auto", messages=body.messages)
    rid = request_id(request)
    try:
        return await run_chat(services, DEMO_PRINCIPAL, req, rid, demo=True)
    except ApiError as exc:
        if exc.code != "content_filter":
            raise
        # A block is the expected outcome here, not a failed request: answer 200 in the
        # shape of a withheld reply (no content, finish_reason "content_filter").
        return {
            "id": f"chatcmpl-{rid}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": None,  # the LLM was never called
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": None},
                    "finish_reason": "content_filter",
                }
            ],
            "usage": None,
            **exc.extra,
        }
