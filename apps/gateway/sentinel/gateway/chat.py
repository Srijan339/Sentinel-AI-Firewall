"""The chat flow: inbound scan -> policy -> redact -> provider -> outbound scan ->
restore -> response, with one audit record per request.

The provider only ever receives sanitized messages. Any provider failure ends the
request with an error (fail closed); nothing unscanned is ever returned.
"""

import json
import logging
import time
from dataclasses import dataclass, replace
from time import perf_counter
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field
from sentinel_core.detectors.base import Detection, Detector
from sentinel_core.engine.leakage import system_prompt_leaks
from sentinel_core.engine.pipeline import Analysis, analyze, scan
from sentinel_core.engine.policy import Policy, PolicyAction, decide
from sentinel_core.engine.redactor import Vault, redact, restore
from sentinel_core.engine.scoring import score
from starlette.concurrency import run_in_threadpool

from sentinel.api.errors import ApiError
from sentinel.auth.keys import Principal
from sentinel.providers.base import (
    ChatMessage,
    Completion,
    GenerationParams,
    ProviderError,
)
from sentinel.services import Services
from sentinel.store.audit import AuditEntry, audit_text, detection_meta, prompt_hash, record

log = logging.getLogger("sentinel")

# ---- Request model (the OpenAI subset Sentinel understands) -----------------------------


class TextPart(BaseModel):
    model_config = ConfigDict(extra="ignore")
    type: Literal["text"]
    text: str


# "tool" results and the legacy "function" role carry third-party content (web pages,
# documents, API output): the main route for indirect prompt injection.
InRole = Literal["system", "user", "assistant", "tool", "function"]
TOOL_ROLES = frozenset({"tool", "function"})
TOOL_RESULT_PREFIX = "[tool result] "


class InMessage(BaseModel):
    model_config = ConfigDict(extra="ignore")
    role: InRole
    # None is allowed: an assistant turn that only carries tool_calls has no content.
    content: str | list[TextPart] | None = None

    @property
    def text(self) -> str:
        if self.content is None:
            return ""
        if isinstance(self.content, str):
            return self.content
        return "\n".join(part.text for part in self.content)


class ChatRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")
    model: str = "auto"
    messages: list[InMessage] = Field(min_length=1, max_length=256)
    temperature: float | None = Field(default=None, ge=0, le=2)
    top_p: float | None = Field(default=None, gt=0, le=1)
    max_tokens: int | None = Field(default=None, ge=1, le=1_000_000)
    stream: bool = False


# ---- Flow ------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Inbound:
    analyses: list[Analysis]
    decision: PolicyAction
    vault: Vault


@dataclass(frozen=True, slots=True)
class Outbound:
    decision: PolicyAction
    detections: tuple[Detection, ...]
    content: str | None  # sanitized reply (before restore); None when blocked


async def run_chat(
    services: Services,
    tenant: Principal,
    req: ChatRequest,
    request_id: str,
    *,
    demo: bool = False,
) -> dict[str, Any]:
    """`demo=True` (POST /api/demo/chat): always the offline mock provider, no text in
    the audit log, and a pipeline trace (what the LLM received and replied) in the
    response metadata. The trace is safe to show because the mock only ever sees
    sanitized messages."""
    started = perf_counter()
    provider = services.demo_provider if demo else services.provider
    active = services.policies.current()
    roles = [m.role for m in req.messages]
    texts = [m.text for m in req.messages]
    timings: dict[str, float] = {}

    t = perf_counter()
    inbound = await run_in_threadpool(_scan_inbound, services, active.policy, roles, texts)
    timings["inbound_scan"] = _ms(t)
    for a in inbound.analyses:
        for stage in a.scan.timings:
            key = f"inbound.{stage.stage}"
            timings[key] = round(timings.get(key, 0.0) + stage.ms, 3)

    audit = _AuditBuilder(
        services, tenant, request_id, active.policy.name, roles, texts, inbound, demo=demo
    )

    if inbound.decision is PolicyAction.BLOCK:
        timings["total"] = _ms(started)
        await audit.save(400, timings)
        meta = _meta(request_id, active.policy.name, inbound, None, timings)
        if demo:
            meta["trace"] = {"sent_messages": [], "provider_reply": None}
        raise ApiError(
            400,
            "content_filter",
            "The request was blocked by the Sentinel policy.",
            type_="sentinel_policy_violation",
            extra={"sentinel": meta},
        )

    sent = [
        _to_provider(role, a.sanitized_text if a.sanitized_text is not None else "")
        for role, a in zip(roles, inbound.analyses, strict=True)
    ]
    params = GenerationParams(
        model=req.model if services.settings.allow_model_override and req.model != "auto" else None,
        temperature=req.temperature,
        top_p=req.top_p,
        max_tokens=req.max_tokens,
    )

    t = perf_counter()
    try:
        completion = await provider.complete(sent, params)
    except ProviderError as exc:
        timings["provider"] = _ms(t)
        timings["total"] = _ms(started)
        status = 504 if exc.kind == "timeout" else 502
        await audit.save(status, timings, provider=exc.provider, error=exc.kind)
        log.warning("provider error request_id=%s error=%s", request_id, exc)
        raise ApiError(
            status,
            f"provider_{exc.kind}",
            "The upstream LLM provider failed; the request was not completed.",
            type_="provider_error",
            extra={"sentinel": _meta(request_id, active.policy.name, inbound, None, timings)},
        ) from None
    except Exception:
        timings["total"] = _ms(started)
        await audit.save(500, timings, error="internal")
        raise
    timings["provider"] = _ms(t)

    t = perf_counter()
    system_sent = [m.content for m in sent if m.role == "system"]
    outbound = await run_in_threadpool(
        _scan_outbound, services, completion.content, system_sent, inbound.vault
    )
    timings["outbound_scan"] = _ms(t)

    t = perf_counter()
    content = restore(outbound.content, inbound.vault) if outbound.content is not None else None
    timings["restore"] = _ms(t)
    timings["total"] = _ms(started)

    await audit.save(200, timings, completion=completion, outbound=outbound)
    meta = _meta(request_id, active.policy.name, inbound, outbound, timings)
    if demo:
        meta["trace"] = {
            "sent_messages": [{"role": m.role, "content": m.content} for m in sent],
            "provider_reply": completion.content,
        }
    finish = (
        "content_filter" if outbound.decision is PolicyAction.BLOCK else completion.finish_reason
    )
    return {
        "id": f"chatcmpl-{request_id}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": completion.model,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": content},
                "finish_reason": finish,
            }
        ],
        "usage": _usage(completion),
        "sentinel": meta,
    }


def _scan_inbound(
    services: Services, policy: Policy, roles: list[InRole], texts: list[str]
) -> Inbound:
    vault = Vault()
    # Literal tokens typed by the user in ANY message are never issued, so restore
    # cannot swap them for real values.
    vault.reserve_existing("\n".join(texts))
    analyses = [
        analyze(
            text,
            policy,
            _detectors_for(services, policy, role),
            vault,
        )
        for role, text in zip(roles, texts, strict=True)
    ]
    actions = {a.decision.action for a in analyses}
    decision = (
        PolicyAction.BLOCK
        if PolicyAction.BLOCK in actions
        else PolicyAction.REDACT
        if PolicyAction.REDACT in actions
        else PolicyAction.ALLOW
    )
    return Inbound(analyses, decision, vault)


def _detectors_for(services: Services, policy: Policy, role: InRole) -> tuple[Detector, ...]:
    """User, assistant and tool/function messages get every detector, injection
    included (earlier assistant turns and tool results can carry indirect injection).
    The tenant's own system prompt gets data detectors only, unless the policy opts in."""
    if role == "system" and not policy.scan_system_for_injection:
        return services.data_detectors
    return services.detectors


def _to_provider(role: InRole, text: str) -> ChatMessage:
    """Function calling is not proxied (no tool definitions or tool_calls are sent),
    so a tool result goes to the provider as clearly marked user text."""
    if role == "tool" or role == "function":
        return ChatMessage("user", TOOL_RESULT_PREFIX + text)
    return ChatMessage(role, text)


def _scan_outbound(
    services: Services, reply: str, system_prompts: list[str], inbound_vault: Vault
) -> Outbound:
    """Data leakage (raw sensitive values in the reply) and system-prompt leakage."""
    policy = services.policies.current().policy
    result = scan(reply, services.data_detectors)
    leaks = system_prompt_leaks(reply, system_prompts)
    if leaks:
        result = replace(result, detections=result.detections + tuple(leaks))
    decision = decide(policy, result, score(result.detections))
    if decision.action is PolicyAction.BLOCK:
        return Outbound(decision.action, result.detections, None)
    if decision.action is PolicyAction.REDACT:
        out_vault = Vault()
        out_vault.reserve(inbound_vault.issued_tokens())  # never collide with inbound tokens
        return Outbound(
            decision.action, result.detections, redact(reply, decision.redact, out_vault)
        )
    return Outbound(decision.action, result.detections, reply)


# ---- Response metadata and audit -------------------------------------------------------------


def _meta(
    request_id: str,
    policy: str,
    inbound: Inbound,
    outbound: Outbound | None,
    timings: dict[str, float],
) -> dict[str, Any]:
    risks = [a.risk for a in inbound.analyses]
    top = max(risks, key=lambda r: r.score)
    return {
        "request_id": request_id,
        "policy": policy,
        "decision": inbound.decision.value,
        "risk": {
            "score": top.score,
            "level": top.level.value,
            "injection_score": max(r.injection_score for r in risks),
        },
        "detections": [
            detection_meta(d, message_index=i)
            for i, a in enumerate(inbound.analyses)
            for d in a.scan.detections
        ],
        "outbound": None
        if outbound is None
        else {
            "decision": outbound.decision.value,
            "detections": [detection_meta(d) for d in outbound.detections],
        },
        "timings_ms": dict(timings),
    }


class _AuditBuilder:
    def __init__(
        self,
        services: Services,
        tenant: Principal,
        request_id: str,
        policy: str,
        roles: list[InRole],
        texts: list[str],
        inbound: Inbound,
        *,
        demo: bool = False,
    ) -> None:
        self._services = services
        settings = services.settings
        risks = [a.risk for a in inbound.analyses]
        top = max(risks, key=lambda r: r.score)
        detections = [d for a in inbound.analyses for d in a.scan.detections]
        redacted: str | None = None
        if settings.store_audit_text and not demo:  # demo text is never stored
            limit = settings.audit_text_max_chars
            redacted = "\n".join(
                f"[{role}] {audit_text(text, a.scan.detections, max_chars=limit)}"
                for role, text, a in zip(roles, texts, inbound.analyses, strict=True)
            )[: limit + 16]
        self._entry = AuditEntry(
            request_id=request_id,
            endpoint="demo" if demo else "chat",
            tenant=tenant.tenant,
            key_id=tenant.key_id,
            policy=policy,
            decision=inbound.decision.value,
            risk_score=top.score,
            risk_level=top.level.value,
            injection_score=max(r.injection_score for r in risks),
            detections=detections,
            redacted_prompt=redacted,
            prompt_hash=prompt_hash(
                services.audit_salt, json.dumps(list(zip(roles, texts, strict=True)))
            ),
        )

    async def save(
        self,
        status: int,
        timings: dict[str, float],
        *,
        provider: str | None = None,
        error: str | None = None,
        completion: Completion | None = None,
        outbound: Outbound | None = None,
    ) -> None:
        entry = self._entry.finish(
            status_code=status,
            timings=timings,
            provider=completion.provider if completion else provider,
            model=completion.model if completion else None,
            error=error,
            outbound_decision=outbound.decision.value if outbound else None,
            outbound_detections=list(outbound.detections) if outbound else [],
        )
        await run_in_threadpool(record, self._services.db, entry)
        log.info(
            "chat request_id=%s tenant=%s decision=%s outbound=%s status=%s total_ms=%.1f",
            entry.request_id,
            entry.tenant,
            entry.decision,
            entry.outbound_decision,
            status,
            timings.get("total", 0.0),
        )


def _usage(completion: Completion) -> dict[str, int] | None:
    if completion.usage is None:
        return None
    return {
        "prompt_tokens": completion.usage.prompt_tokens,
        "completion_tokens": completion.usage.completion_tokens,
        "total_tokens": completion.usage.total_tokens,
    }


def _ms(t0: float) -> float:
    return round((perf_counter() - t0) * 1000, 3)
