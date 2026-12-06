"""Admin API (/api/*): analyze, audit logs, stats and policy management.

Reads need an admin (key or session), or demo mode for anonymous visitors.
Changing the active policy always needs an admin."""

import csv
import io
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Query, Request, Response
from pydantic import BaseModel, Field, model_validator
from sentinel_core.detectors.base import Category
from sentinel_core.engine.pipeline import analyze
from sentinel_core.engine.policy import Policy, PolicyError, parse_policy
from starlette.concurrency import run_in_threadpool

from sentinel.api.auth import record_auth_event
from sentinel.api.deps import Admin, Caller, Reader, ServicesDep
from sentinel.api.errors import ApiError, request_id
from sentinel.services import ActivePolicy, Services
from sentinel.store.audit import AuditEntry, audit_text, detection_meta, prompt_hash, record
from sentinel.store.models import PolicyChange, utcnow
from sentinel.store.queries import LogFilter, list_events, stats

router = APIRouter(prefix="/api", tags=["admin"])

Decision = Literal["ALLOW", "REDACT", "BLOCK"]
_NAME = r"^[a-z0-9][a-z0-9-]{0,63}$"


# ---- Analyze ------------------------------------------------------------------------------


class AnalyzeRequest(BaseModel):
    text: str = Field(max_length=200_000)
    policy: str | None = Field(default=None, pattern=_NAME)


@router.post("/analyze")
async def analyze_text(
    body: AnalyzeRequest, request: Request, services: ServicesDep, caller: Reader
) -> dict[str, Any]:
    return await run_in_threadpool(_analyze, services, body, request_id(request), caller)


def _analyze(services: Services, body: AnalyzeRequest, rid: str, caller: Caller) -> dict[str, Any]:
    if body.policy is None:
        policy = services.policies.current().policy
    else:
        try:
            policy = services.library.load(body.policy).policy
        except PolicyError:
            raise ApiError(422, "unknown_policy", "Unknown policy name.") from None
    a = analyze(body.text, policy, services.detectors)
    timings = {t.stage: t.ms for t in a.scan.timings}
    timings["total"] = round(a.scan.total_ms, 3)
    settings = services.settings
    record(
        services.db,
        AuditEntry(
            request_id=rid,
            endpoint="analyze",
            tenant=None,
            key_id=None,
            policy=policy.name,
            decision=a.decision.action.value,
            risk_score=a.risk.score,
            risk_level=a.risk.level.value,
            injection_score=a.risk.injection_score,
            detections=list(a.scan.detections),
            redacted_prompt=audit_text(
                body.text, a.scan.detections, max_chars=settings.audit_text_max_chars
            )
            # Anonymous demo visitors' text is never stored.
            if settings.store_audit_text and caller.is_admin
            else None,
            prompt_hash=prompt_hash(services.audit_salt, body.text),
            status_code=200,
            timings=timings,
        ),
    )
    return {
        "request_id": rid,
        "policy": policy.name,
        "decision": a.decision.action.value,
        "reasons": list(a.decision.reasons),
        "risk": {
            "score": a.risk.score,
            "level": a.risk.level.value,
            "injection_score": a.risk.injection_score,
        },
        "detections": [detection_meta(d) for d in a.scan.detections],
        "sanitized_text": a.sanitized_text,
        "timings_ms": timings,
    }


# ---- Logs and stats -------------------------------------------------------------------------


@router.get("/logs")
def get_logs(
    services: ServicesDep,
    caller: Reader,
    page: Annotated[int, Query(ge=1, le=100_000)] = 1,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    decision: Decision | None = None,
    category: Category | None = None,
    entity_type: Annotated[str | None, Query(pattern=r"^[A-Z0-9_]{1,64}$")] = None,
    endpoint: Literal["chat", "analyze", "demo"] | None = None,
    tenant: Annotated[str | None, Query(max_length=64)] = None,
    since: datetime | None = None,
    until: datetime | None = None,
) -> dict[str, Any]:
    f = LogFilter(
        decision=decision,
        category=category.value if category else None,
        entity_type=entity_type,
        endpoint=endpoint,
        tenant=tenant,
        since=since,
        until=until,
    )
    result = list_events(services.db, f, page=page, limit=limit)
    if not caller.is_admin:
        for item in result["items"]:
            item["redacted_prompt"] = None  # demo visitors see metadata only
    return result


EXPORT_MAX_ROWS = 10_000
EXPORT_COLUMNS = (
    "id",
    "created_at",
    "request_id",
    "endpoint",
    "tenant",
    "policy",
    "decision",
    "outbound_decision",
    "status_code",
    "risk_score",
    "risk_level",
    "injection_score",
    "categories",
    "entity_types",
    "outbound_entity_types",
    "provider",
    "model",
    "error",
    "total_ms",
    "redacted_prompt",
)


def _csv_cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, list):
        value = ";".join(str(v) for v in value)
    text = str(value)
    # A cell starting with one of these is a formula in Excel / Sheets / LibreOffice.
    if text.startswith(("=", "+", "-", "@", "\t", "\r")):
        text = "'" + text
    return text


@router.get("/logs/export.csv")
def export_logs(
    services: ServicesDep,
    caller: Reader,
    decision: Decision | None = None,
    category: Category | None = None,
    entity_type: Annotated[str | None, Query(pattern=r"^[A-Z0-9_]{1,64}$")] = None,
    endpoint: Literal["chat", "analyze", "demo"] | None = None,
    tenant: Annotated[str | None, Query(max_length=64)] = None,
    since: datetime | None = None,
    until: datetime | None = None,
) -> Response:
    """The filtered log (newest first, at most 10,000 rows) as CSV."""
    f = LogFilter(
        decision=decision,
        category=category.value if category else None,
        entity_type=entity_type,
        endpoint=endpoint,
        tenant=tenant,
        since=since,
        until=until,
    )
    items = list_events(services.db, f, page=1, limit=EXPORT_MAX_ROWS)["items"]
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(EXPORT_COLUMNS)
    for item in items:
        if not caller.is_admin:
            item["redacted_prompt"] = None
        writer.writerow([_csv_cell(item[c]) for c in EXPORT_COLUMNS])
    stamp = utcnow().strftime("%Y%m%d-%H%M%S")
    return Response(
        out.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="sentinel-audit-{stamp}.csv"'},
    )


@router.get("/stats")
def get_stats(
    services: ServicesDep, _: Reader, hours: Annotated[int, Query(ge=1, le=24 * 90)] = 24
) -> dict[str, Any]:
    return stats(services.db, hours=hours)


# ---- Policies ----------------------------------------------------------------------------


class PolicyUpdate(BaseModel):
    name: str | None = Field(default=None, max_length=64)
    yaml: str | None = Field(default=None, max_length=64_000)

    @model_validator(mode="after")
    def _exactly_one(self) -> "PolicyUpdate":
        if (self.name is None) == (self.yaml is None):
            raise ValueError("give exactly one of 'name' or 'yaml'")
        return self


def _policy_view(services: Services) -> dict[str, Any]:
    active = services.policies.current()
    return {
        "active": {
            "name": active.policy.name,
            "version": active.policy.version,
            "description": active.policy.description,
            "source": active.source,
            "yaml": active.yaml,
        },
        "available": services.library.names(),
    }


@router.get("/policies")
def get_policies(services: ServicesDep, _: Reader) -> dict[str, Any]:
    return _policy_view(services)


class DryRunRequest(BaseModel):
    yaml: str = Field(max_length=64_000)
    prompt: str = Field(max_length=20_000)


def _evaluation(policy: Policy, text: str, services: Services) -> dict[str, Any]:
    a = analyze(text, policy, services.detectors)
    return {
        "policy": policy.name,
        "decision": a.decision.action.value,
        "reasons": list(a.decision.reasons),
        "risk": {
            "score": a.risk.score,
            "level": a.risk.level.value,
            "injection_score": a.risk.injection_score,
        },
        "detections": [detection_meta(d) for d in a.scan.detections],
        "sanitized_text": a.sanitized_text,
    }


@router.post("/policies/dry-run")
async def dry_run_policy(body: DryRunRequest, services: ServicesDep, _: Reader) -> dict[str, Any]:
    """Validate a draft policy and compare its decision on a sample prompt with the
    active policy's. Nothing is saved: no policy change, no audit row, no text."""
    try:
        draft = parse_policy(body.yaml)
    except PolicyError as exc:
        # The message describes the caller's own YAML; no other request data.
        raise ApiError(422, "invalid_policy", str(exc)[:2000]) from None
    active = services.policies.current().policy

    def evaluate() -> dict[str, Any]:
        return {
            "valid": True,
            "policy": {"name": draft.name, "version": draft.version},
            "draft": _evaluation(draft, body.prompt, services),
            "active": _evaluation(active, body.prompt, services),
        }

    return await run_in_threadpool(evaluate)


@router.put("/policies")
def put_policy(body: PolicyUpdate, services: ServicesDep, caller: Admin) -> dict[str, Any]:
    try:
        if body.name is not None:
            new = services.library.load(body.name)
        else:
            assert body.yaml is not None  # noqa: S101 - guaranteed by the validator
            new = ActivePolicy(parse_policy(body.yaml), body.yaml, "yaml")
    except PolicyError as exc:
        # Validation messages describe the policy, which the admin wrote; no request data.
        raise ApiError(422, "invalid_policy", str(exc)[:2000]) from None
    with services.db.session() as s:
        s.add(
            PolicyChange(
                name=new.policy.name, version=new.policy.version, source=new.source, yaml=new.yaml
            )
        )
    record_auth_event(services, "policy_change", caller.actor, new.policy.name)
    services.policies.set(new)  # hot reload: the next request uses it
    return _policy_view(services)
