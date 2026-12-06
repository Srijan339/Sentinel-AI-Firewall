"""Policy-as-code: a validated YAML document decides ALLOW / REDACT / BLOCK.

Decision order:
1. A detector crashed -> `on_detector_error` (default BLOCK: fail closed).
2. Risk level below `risk_threshold` -> ALLOW.
3. Each detection is matched to its entity rule, else its category rule; hits below
   the rule's `min_confidence` are ignored.
4. Any BLOCK hit -> BLOCK; else any REDACT hit -> REDACT those spans; else ALLOW.

YAML is read with `yaml.safe_load` only, so tags like !!python/object are refused.
"""

from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from sentinel_core.detectors.base import Category, Detection
from sentinel_core.detectors.registry import ENTITY_CATEGORIES, KNOWN_ENTITY_TYPES
from sentinel_core.engine.results import ScanResult
from sentinel_core.engine.scoring import RiskAssessment, RiskLevel


class PolicyAction(StrEnum):
    ALLOW = "ALLOW"
    REDACT = "REDACT"
    BLOCK = "BLOCK"


class PolicyError(ValueError):
    """The policy file is missing, unparsable or invalid."""


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    action: PolicyAction
    min_confidence: float = Field(default=0.0, ge=0.0, le=1.0)


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")
    description: str = ""
    version: int = Field(default=1, ge=1)
    # Requests whose risk level is below this are allowed untouched.
    risk_threshold: RiskLevel = RiskLevel.LOW
    on_detector_error: PolicyAction = PolicyAction.BLOCK
    # Also run injection detection on the tenant's own system prompt (off: the
    # system prompt is trusted, and instruction-like text there is expected).
    scan_system_for_injection: bool = False
    categories: dict[Category, Rule]
    entities: dict[str, Rule] = Field(default_factory=dict)

    @field_validator("entities")
    @classmethod
    def _known_entities(cls, entities: dict[str, Rule]) -> dict[str, Rule]:
        unknown = sorted(set(entities) - KNOWN_ENTITY_TYPES)
        if unknown:
            raise ValueError(f"unknown entity type(s): {', '.join(unknown)}")
        return entities

    @model_validator(mode="after")
    def _complete_and_coherent(self) -> "Policy":
        missing = [c.value for c in Category if c not in self.categories]
        if missing:
            raise ValueError(f"missing rules for categories: {', '.join(missing)}")
        injection_rules = [self.categories[Category.INJECTION]] + [
            r for e, r in self.entities.items() if ENTITY_CATEGORIES.get(e) is Category.INJECTION
        ]
        if any(r.action is PolicyAction.REDACT for r in injection_rules):
            raise ValueError("INJECTION rules cannot use REDACT: attacks are allowed or blocked")
        return self

    def rule_for(self, d: Detection) -> Rule:
        return self.entities.get(d.entity_type) or self.categories[d.category]


@dataclass(frozen=True, slots=True)
class Decision:
    action: PolicyAction
    reasons: tuple[str, ...]
    redact: tuple[Detection, ...] = ()  # spans to replace with tokens (REDACT only)
    triggered: tuple[Detection, ...] = ()  # every hit a rule acted on


def decide(policy: Policy, scan: ScanResult, risk: RiskAssessment) -> Decision:
    if scan.errors:
        names = ", ".join(f"{e.detector} ({e.error})" for e in scan.errors)
        reason = f"detector failure: {names}; on_detector_error={policy.on_detector_error}"
        if policy.on_detector_error is PolicyAction.BLOCK:
            return Decision(PolicyAction.BLOCK, (reason,))
        error_reasons: tuple[str, ...] = (reason,)
    else:
        error_reasons = ()

    if risk.level < policy.risk_threshold and not scan.errors:
        return Decision(
            PolicyAction.ALLOW, (f"risk {risk.level} is below threshold {policy.risk_threshold}",)
        )

    blocked: list[Detection] = []
    redacted: list[Detection] = []
    for d in scan.detections:
        rule = policy.rule_for(d)
        if d.confidence < rule.min_confidence:
            continue
        if rule.action is PolicyAction.BLOCK:
            blocked.append(d)
        elif rule.action is PolicyAction.REDACT:
            redacted.append(d)

    def why(action: PolicyAction, hits: list[Detection]) -> tuple[str, ...]:
        return tuple(f"{action}: {d.category}/{d.entity_type} ({d.confidence:.2f})" for d in hits)

    if blocked:
        return Decision(
            PolicyAction.BLOCK, error_reasons + why(PolicyAction.BLOCK, blocked), (), tuple(blocked)
        )
    if redacted or (policy.on_detector_error is PolicyAction.REDACT and scan.errors):
        return Decision(
            PolicyAction.REDACT,
            error_reasons + why(PolicyAction.REDACT, redacted),
            tuple(redacted),
            tuple(redacted),
        )
    return Decision(PolicyAction.ALLOW, error_reasons or ("no rule triggered",))


def parse_policy(text: str) -> Policy:
    try:
        data: Any = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise PolicyError(f"invalid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise PolicyError("policy must be a YAML mapping at the top level")
    try:
        return Policy.model_validate(data)
    except ValidationError as exc:
        raise PolicyError(f"invalid policy: {exc}") from exc


def load_policy(path: Path) -> Policy:
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise PolicyError(f"policy file not found: {path.name}") from exc
    return parse_policy(text)
