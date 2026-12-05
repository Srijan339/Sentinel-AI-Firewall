"""Read side of the audit log: filtered pages and summary statistics."""

from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Select, func, select

from sentinel.store.audit import parse_tags
from sentinel.store.db import Database
from sentinel.store.models import AuditEvent, utcnow


@dataclass(frozen=True, slots=True)
class LogFilter:
    decision: str | None = None
    category: str | None = None
    entity_type: str | None = None
    endpoint: str | None = None
    tenant: str | None = None
    since: datetime | None = None
    until: datetime | None = None


def as_utc(value: datetime) -> datetime:
    """SQLite drops the timezone: stored values are UTC, so label them as such."""
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _apply(query: Select[Any], f: LogFilter) -> Select[Any]:
    if f.decision:
        query = query.where(AuditEvent.decision == f.decision)
    if f.category:
        query = query.where(AuditEvent.categories.contains(f",{f.category},", autoescape=True))
    if f.entity_type:
        query = query.where(AuditEvent.entity_types.contains(f",{f.entity_type},", autoescape=True))
    if f.endpoint:
        query = query.where(AuditEvent.endpoint == f.endpoint)
    if f.tenant:
        query = query.where(AuditEvent.tenant == f.tenant)
    if f.since:
        query = query.where(AuditEvent.created_at >= f.since)
    if f.until:
        query = query.where(AuditEvent.created_at < f.until)
    return query


def event_dict(e: AuditEvent) -> dict[str, Any]:
    return {
        "id": e.id,
        "created_at": as_utc(e.created_at).isoformat(),
        "request_id": e.request_id,
        "endpoint": e.endpoint,
        "tenant": e.tenant,
        "policy": e.policy,
        "decision": e.decision,
        "status_code": e.status_code,
        "risk_score": e.risk_score,
        "risk_level": e.risk_level,
        "injection_score": e.injection_score,
        "categories": parse_tags(e.categories),
        "entity_types": parse_tags(e.entity_types),
        "detections": e.detections,
        "outbound_decision": e.outbound_decision,
        "outbound_entity_types": parse_tags(e.outbound_entity_types),
        "provider": e.provider,
        "model": e.model,
        "error": e.error,
        "timings_ms": e.timings_ms,
        "total_ms": e.total_ms,
        "redacted_prompt": e.redacted_prompt,
        "prompt_hash": e.prompt_hash,
    }


def list_events(db: Database, f: LogFilter, *, page: int, limit: int) -> dict[str, Any]:
    with db.session() as s:
        total = s.scalar(_apply(select(func.count(AuditEvent.id)), f)) or 0
        rows = s.scalars(
            _apply(select(AuditEvent), f)
            .order_by(AuditEvent.id.desc())
            .offset((page - 1) * limit)
            .limit(limit)
        ).all()
        return {
            "total": total,
            "page": page,
            "limit": limit,
            "items": [event_dict(r) for r in rows],
        }


def stats(db: Database, *, hours: int) -> dict[str, Any]:
    since = utcnow() - timedelta(hours=hours)
    with db.session() as s:
        rows = s.execute(
            select(
                AuditEvent.created_at,
                AuditEvent.decision,
                AuditEvent.categories,
                AuditEvent.entity_types,
                AuditEvent.total_ms,
            ).where(AuditEvent.created_at >= since)
        ).all()
    by_decision: Counter[str] = Counter()
    by_category: Counter[str] = Counter()
    by_entity: Counter[str] = Counter()
    timeline: dict[str, Counter[str]] = {}
    latencies: list[float] = []
    for created, decision, categories, entities, total_ms in rows:
        by_decision[decision] += 1
        by_category.update(parse_tags(categories))
        by_entity.update(parse_tags(entities))
        latencies.append(total_ms)
        hour = as_utc(created).replace(minute=0, second=0, microsecond=0).isoformat()
        timeline.setdefault(hour, Counter())[decision] += 1
    return {
        "window_hours": hours,
        "total": len(rows),
        "by_decision": {d: by_decision.get(d, 0) for d in ("ALLOW", "REDACT", "BLOCK")},
        "by_category": dict(by_category.most_common()),
        "by_entity_type": dict(by_entity.most_common()),
        "latency_ms": {"p50": _pct(latencies, 50), "p95": _pct(latencies, 95)},
        "timeline": [
            {
                "hour": hour,
                "total": sum(c.values()),
                **{d: c.get(d, 0) for d in ("ALLOW", "REDACT", "BLOCK")},
            }
            for hour, c in sorted(timeline.items())
        ],
    }


def _pct(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    k = max(0, min(len(ordered) - 1, round(pct / 100 * len(ordered)) - 1))
    return round(ordered[k], 3)
