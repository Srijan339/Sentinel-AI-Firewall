"""What goes into the audit log, and what never does.

Stored: decision, risk, categories, entity types, detection metadata (no values),
timings, a salted hash of the prompt and the prompt with EVERY detected value
replaced by a token (whatever the policy did with it). Never stored: the raw
prompt, the raw response, vault contents or keys.

Limitation: text that no detector recognises stays in the redacted prompt. Set
SENTINEL_AUDIT_STORE_TEXT=false to keep no text at all.
"""

import hashlib
import hmac
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from typing import Any

from pydantic import SecretStr
from sentinel_core.detectors.base import Category, Detection
from sentinel_core.engine.pipeline import resolve_overlaps
from sentinel_core.engine.redactor import Vault, redact

from sentinel.store.db import Database
from sentinel.store.models import AuditEvent


def prompt_hash(salt: SecretStr, text: str) -> str:
    """HMAC-SHA256: lets you find repeats of a prompt without storing it."""
    return hmac.new(
        salt.get_secret_value().encode(), text.encode("utf-8"), hashlib.sha256
    ).hexdigest()


def audit_text(text: str, detections: Iterable[Detection], *, max_chars: int) -> str:
    data = [d for d in resolve_overlaps(detections) if d.category is not Category.INJECTION]
    redacted = redact(text, data, Vault())  # throwaway vault: values are never kept
    return redacted if len(redacted) <= max_chars else redacted[:max_chars] + "..."


def tag_list(values: Iterable[str]) -> str:
    """{"PII", "SECRET"} -> ",PII,SECRET," (sorted, for LIKE filtering)."""
    return "," + "".join(f"{v}," for v in sorted(set(values)))


def parse_tags(stored: str) -> list[str]:
    return [v for v in stored.split(",") if v]


def detection_meta(d: Detection, message_index: int | None = None) -> dict[str, Any]:
    """A detection without its value: what, where (offsets), how sure, which detector."""
    meta: dict[str, Any] = {
        "category": d.category.value,
        "entity_type": d.entity_type,
        "confidence": d.confidence,
        "detector": d.detector,
        "start": d.start,
        "end": d.end,
    }
    if message_index is not None:
        meta = {"message_index": message_index, **meta}
    return meta


@dataclass(frozen=True, slots=True)
class AuditEntry:
    request_id: str
    endpoint: str
    tenant: str | None
    key_id: str | None
    policy: str
    decision: str
    risk_score: int
    risk_level: str
    injection_score: float
    detections: list[Detection]
    redacted_prompt: str | None
    prompt_hash: str
    status_code: int = 0
    timings: dict[str, float] = field(default_factory=dict)
    provider: str | None = None
    model: str | None = None
    error: str | None = None
    outbound_decision: str | None = None
    outbound_detections: list[Detection] = field(default_factory=list)

    def finish(self, **changes: Any) -> "AuditEntry":
        return replace(self, **changes)


def record(db: Database, entry: AuditEntry) -> None:
    with db.session() as s:
        s.add(
            AuditEvent(
                request_id=entry.request_id,
                endpoint=entry.endpoint,
                tenant=entry.tenant,
                key_id=entry.key_id,
                policy=entry.policy,
                decision=entry.decision,
                status_code=entry.status_code,
                risk_score=entry.risk_score,
                risk_level=entry.risk_level,
                injection_score=entry.injection_score,
                categories=tag_list(d.category.value for d in entry.detections),
                entity_types=tag_list(d.entity_type for d in entry.detections),
                detections=[detection_meta(d) for d in entry.detections],
                outbound_decision=entry.outbound_decision,
                outbound_entity_types=tag_list(d.entity_type for d in entry.outbound_detections),
                provider=entry.provider,
                model=entry.model,
                error=entry.error,
                timings_ms=entry.timings,
                total_ms=entry.timings.get("total", 0.0),
                redacted_prompt=entry.redacted_prompt,
                prompt_hash=entry.prompt_hash,
            )
        )
