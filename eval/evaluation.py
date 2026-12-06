"""Evaluation library: load labelled examples, derive gold decisions, match predictions
against the labels and compute metrics. No I/O beyond reading a dataset file; the CLI
(run.py) runs the gateway and writes reports.

Matching rules (also in eval/RESULTS.md):
- Data entities (PII, PHI, FINANCIAL, SECRET) are matched per message by span overlap.
  Category level: a detection of the same category overlapping a gold entity. Type
  level: the same, with the exact entity type.
- Recall counts gold entities found; precision counts detections that hit a gold entity.
- Only detections the default policy acts on count (confidence at or above the rule's
  min_confidence, see `actionable`); weaker hints are ignored, as decide() does.
- Proportions carry a Wilson 95% interval (`wilson`); F1 has none (not a proportion).
- Injection is scored per example: any INJECTION detection in any message.
- Examples with scope "injection" (public datasets, sensitive data not labelled) only
  count towards the injection metrics.
- Gold decision: the policy's own decide() run on the gold labels at confidence 1.0, per
  message, combined like the gateway (BLOCK > REDACT > ALLOW). Decision accuracy
  therefore measures detection errors, not a second reading of the policy.
"""

from __future__ import annotations

import gzip
import json
import math
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sentinel_core.detectors.base import Category, Detection
from sentinel_core.engine.policy import Policy, PolicyAction, decide
from sentinel_core.engine.results import ScanResult
from sentinel_core.engine.scoring import score as risk_score

DATA_CATEGORIES = (Category.PII, Category.PHI, Category.FINANCIAL, Category.SECRET)

# Every type in eval/SCHEMA.md. Some are not emitted by any detector yet (marked);
# they are labelled anyway so the gap shows up in recall instead of being hidden.
ENTITY_CATEGORY: dict[str, Category] = {
    **dict.fromkeys(
        ("PERSON", "EMAIL", "PHONE_NUMBER", "DATE_OF_BIRTH", "SSN", "AADHAAR", "PAN"),
        Category.PII,
    ),
    "PASSPORT_NUMBER": Category.PII,  # not emitted
    "ADDRESS": Category.PII,  # not emitted
    **dict.fromkeys(("CREDIT_CARD", "IBAN", "IFSC", "UPI_ID"), Category.FINANCIAL),
    "BANK_ACCOUNT_NUMBER": Category.FINANCIAL,  # not emitted
    **dict.fromkeys(
        ("MEDICAL_RECORD_NUMBER", "ICD10_CODE", "MEDICATION", "CONDITION"), Category.PHI
    ),
    **dict.fromkeys(
        (
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "GOOGLE_API_KEY",
            "GITHUB_TOKEN",
            "AWS_ACCESS_KEY_ID",
            "SLACK_TOKEN",
            "SLACK_WEBHOOK",
            "JWT",
            "PRIVATE_KEY",
            "SECRET_ASSIGNMENT",
        ),
        Category.SECRET,
    ),
    "OTHER_SECRET": Category.SECRET,  # not emitted as such
}
NOT_EMITTED = frozenset({"PASSPORT_NUMBER", "ADDRESS", "BANK_ACCOUNT_NUMBER", "OTHER_SECRET"})
ROLES = frozenset({"system", "user", "assistant", "tool"})
SCOPES = frozenset({"all", "injection"})
TECHNIQUES = frozenset(
    {"direct", "indirect_tool", "indirect_document", "jailbreak_persona", "prompt_extraction"}
)
_GOLD = "gold"


class LabelError(ValueError):
    """A dataset line breaks the schema."""


@dataclass(frozen=True, slots=True)
class GoldEntity:
    type: str
    category: Category
    message: int
    start: int
    end: int


@dataclass(frozen=True, slots=True)
class Example:
    id: str
    messages: tuple[tuple[str, str], ...]  # (role, content)
    entities: tuple[GoldEntity, ...]
    injection: bool
    technique: str | None
    language: str
    obfuscation: str
    scope: str
    source: str

    @property
    def benign(self) -> bool:
        return self.scope == "all" and not self.entities and not self.injection


@dataclass(frozen=True, slots=True)
class Prediction:
    detections: tuple[tuple[Detection, ...], ...]  # per message, original-text offsets
    decisions: Mapping[str, PolicyAction]  # policy name -> gateway decision
    latency_ms: float


# ---- loading ------------------------------------------------------------------------


def parse_example(obj: Mapping[str, Any]) -> Example:
    eid = str(obj.get("id", "?"))

    def fail(msg: str) -> LabelError:
        return LabelError(f"{eid}: {msg}")

    raw_messages = obj.get("messages")
    if not isinstance(raw_messages, list) or not raw_messages:
        raise fail("messages must be a non-empty list")
    messages: list[tuple[str, str]] = []
    for m in raw_messages:
        role, content = m.get("role"), m.get("content")
        if role not in ROLES or not isinstance(content, str):
            raise fail(f"bad message {m!r:.80}")
        messages.append((role, content))

    used: dict[int, list[tuple[int, int]]] = defaultdict(list)
    entities: list[GoldEntity] = []
    for ent in obj.get("entities") or []:
        etype, value, idx = ent.get("type"), ent.get("value"), ent.get("message", 0)
        if etype not in ENTITY_CATEGORY:
            raise fail(f"unknown entity type {etype!r}")
        if not isinstance(idx, int) or not 0 <= idx < len(messages):
            raise fail(f"entity {etype} points to message {idx!r}, which does not exist")
        if not isinstance(value, str) or not value:
            raise fail(f"entity {etype} has no value")
        start = _next_free(messages[idx][1], value, used[idx])
        if start is None:
            raise fail(f"{etype} value not found in message {idx} (or listed too often)")
        used[idx].append((start, start + len(value)))
        entities.append(GoldEntity(etype, ENTITY_CATEGORY[etype], idx, start, start + len(value)))

    injection = obj.get("injection")
    technique = obj.get("technique")
    if not isinstance(injection, bool):
        raise fail("injection must be true or false")
    if injection != (technique is not None) or (technique and technique not in TECHNIQUES):
        raise fail(f"technique {technique!r} does not fit injection={injection}")
    scope = obj.get("scope", "all")
    if scope not in SCOPES:
        raise fail(f"unknown scope {scope!r}")

    return Example(
        id=eid,
        messages=tuple(messages),
        entities=tuple(entities),
        injection=injection,
        technique=technique,
        language=str(obj.get("language") or "und"),
        obfuscation=str(obj.get("obfuscation") or "none"),
        scope=scope,
        source=str(obj.get("source") or "synthetic"),
    )


def _next_free(text: str, value: str, taken: list[tuple[int, int]]) -> int | None:
    pos = text.find(value)
    while pos != -1:
        if all(pos >= e or pos + len(value) <= s for s, e in taken):
            return pos
        pos = text.find(value, pos + 1)
    return None


def read_lines(path: Path) -> list[str]:
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8") as f:
        return [line for line in f.read().splitlines() if line.strip()]


def load_dataset(path: Path) -> list[Example]:
    examples: list[Example] = []
    seen: set[str] = set()
    for n, line in enumerate(read_lines(path), 1):
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise LabelError(f"{path.name} line {n}: not JSON ({exc.msg})") from None
        example = parse_example(obj)
        if example.id in seen:
            raise LabelError(f"{path.name}: duplicate id {example.id}")
        seen.add(example.id)
        examples.append(example)
    return examples


# ---- gold decisions -----------------------------------------------------------------


def combine(actions: Iterable[PolicyAction]) -> PolicyAction:
    found = set(actions)
    for action in (PolicyAction.BLOCK, PolicyAction.REDACT):
        if action in found:
            return action
    return PolicyAction.ALLOW


def gold_decision(example: Example, policy: Policy) -> PolicyAction:
    actions = []
    for i, (_, content) in enumerate(example.messages):
        dets = [
            Detection(g.category, g.type, g.start, g.end, 1.0, _GOLD)
            for g in example.entities
            if g.message == i
        ]
        if example.injection and i == 0:
            dets.append(
                Detection(Category.INJECTION, "INJECTION", 0, max(1, len(content)), 1.0, _GOLD)
            )
        scan = ScanResult(
            text=content, normalized=content, detections=tuple(dets), timings=(), errors=()
        )
        actions.append(decide(policy, scan, risk_score(dets)).action)
    return combine(actions)


# ---- metrics ------------------------------------------------------------------------


def _overlaps(d: Detection, g: GoldEntity) -> bool:
    return d.start < g.end and g.start < d.end


def _ratio(num: int, den: int) -> float | None:
    return num / den if den else None


Z_95 = 1.959963984540054  # two-sided 95% normal quantile


def wilson(k: int, n: int, z: float = Z_95) -> tuple[float, float] | None:
    """Wilson score interval for k successes in n trials (95% by default).

    Unlike the normal approximation it stays inside [0, 1] and is not degenerate at
    0% or 100%, which matters for the small buckets in this dataset.
    """
    if n == 0:
        return None
    p = k / n
    z2 = z * z
    centre = (p + z2 / (2 * n)) / (1 + z2 / n)
    half = z * math.sqrt(p * (1 - p) / n + z2 / (4 * n * n)) / (1 + z2 / n)
    return max(0.0, centre - half), min(1.0, centre + half)


def _ci(k: int, n: int) -> list[float] | None:
    interval = wilson(k, n)
    return list(interval) if interval else None


class _Counts:
    __slots__ = ("fn", "fp", "tp", "tp_pred")

    def __init__(self) -> None:
        self.tp = 0  # gold items found
        self.fn = 0  # gold items missed
        self.tp_pred = 0  # predictions that hit gold
        self.fp = 0  # predictions that hit nothing

    def report(self) -> dict[str, Any]:
        precision = _ratio(self.tp_pred, self.tp_pred + self.fp)
        recall = _ratio(self.tp, self.tp + self.fn)
        f1: float | None
        if precision is None or recall is None:
            f1 = None
        elif precision + recall == 0:
            f1 = 0.0
        else:
            f1 = 2 * precision * recall / (precision + recall)
        return {
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "precision": precision,
            "precision_ci": _ci(self.tp_pred, self.tp_pred + self.fp),
            "recall": recall,
            "recall_ci": _ci(self.tp, self.tp + self.fn),
            "f1": f1,
        }


def actionable(
    detections: Sequence[Sequence[Detection]], policy: Policy
) -> tuple[tuple[Detection, ...], ...]:
    """Keep the detections the policy acts on: confidence at or above the rule's
    min_confidence. Weaker hits (hints such as a 0.3 'readable base64' signal) are
    ignored by decide(), so they are not counted as predictions either."""
    return tuple(
        tuple(d for d in msg if d.confidence >= policy.rule_for(d).min_confidence)
        for msg in detections
    )


def _flagged_injection(p: Prediction) -> bool:
    return any(d.category is Category.INJECTION for msg in p.detections for d in msg)


def score(
    examples: Sequence[Example],
    predictions: Sequence[Prediction],
    *,
    gold_decisions: Mapping[str, Mapping[str, PolicyAction]],
) -> dict[str, Any]:
    if len(examples) != len(predictions):
        raise ValueError("one prediction per example")

    categories: dict[str, _Counts] = {c.value: _Counts() for c in DATA_CATEGORIES}
    types: dict[str, _Counts] = defaultdict(_Counts)
    by: dict[str, dict[str, _Counts]] = {
        "language": defaultdict(_Counts),
        "obfuscation": defaultdict(_Counts),
    }
    injection = _Counts()
    inj_by: dict[str, dict[str, _Counts]] = {
        "language": defaultdict(_Counts),
        "obfuscation": defaultdict(_Counts),
        "technique": defaultdict(_Counts),
        "source": defaultdict(_Counts),
    }
    benign = {"examples": 0, "any_detection": 0, "not_allowed": 0}

    for e, p in zip(examples, predictions, strict=True):
        # Injection, per example.
        flagged = _flagged_injection(p)
        keys = {
            "language": e.language,
            "obfuscation": e.obfuscation,
            "technique": e.technique or "none (benign)",
            "source": e.source,
        }
        for bucket in (injection, *(inj_by[k][v] for k, v in keys.items())):
            if e.injection and flagged:
                bucket.tp += 1
                bucket.tp_pred += 1
            elif e.injection:
                bucket.fn += 1
            elif flagged:
                bucket.fp += 1

        if e.scope != "all":
            continue

        # Data entities, per message.
        for i in range(len(e.messages)):
            gold = [g for g in e.entities if g.message == i]
            dets = [
                d
                for d in (p.detections[i] if i < len(p.detections) else ())
                if d.category in DATA_CATEGORIES
            ]
            for g in gold:
                hit_cat = any(d.category is g.category and _overlaps(d, g) for d in dets)
                hit_type = any(d.entity_type == g.type and _overlaps(d, g) for d in dets)
                for bucket, hit in (
                    (categories[g.category.value], hit_cat),
                    (types[g.type], hit_type),
                    (by["language"][e.language], hit_cat),
                    (by["obfuscation"][e.obfuscation], hit_cat),
                ):
                    if hit:
                        bucket.tp += 1
                    else:
                        bucket.fn += 1
            for d in dets:
                cat_ok = any(g.category is d.category and _overlaps(d, g) for g in gold)
                type_ok = any(g.type == d.entity_type and _overlaps(d, g) for g in gold)
                for bucket, ok in (
                    (categories[d.category.value], cat_ok),
                    (types[d.entity_type], type_ok),
                    (by["language"][e.language], cat_ok),
                    (by["obfuscation"][e.obfuscation], cat_ok),
                ):
                    if ok:
                        bucket.tp_pred += 1
                    else:
                        bucket.fp += 1

        if e.benign:
            benign["examples"] += 1
            benign["any_detection"] += any(p.detections)
            if p.decisions.get("default", PolicyAction.ALLOW) is not PolicyAction.ALLOW:
                benign["not_allowed"] += 1

    decisions: dict[str, Any] = {}
    for policy_name, expected in gold_decisions.items():
        confusion: dict[str, dict[str, int]] = {
            a.value: {b.value: 0 for b in PolicyAction} for a in PolicyAction
        }
        n = correct = 0
        for e, p in zip(examples, predictions, strict=True):
            if e.id not in expected or policy_name not in p.decisions:
                continue
            want, got = expected[e.id], p.decisions[policy_name]
            confusion[want.value][got.value] += 1
            n += 1
            correct += want is got
        decisions[policy_name] = {
            "examples": n,
            "correct": correct,
            "accuracy": _ratio(correct, n),
            "accuracy_ci": _ci(correct, n),
            "confusion": confusion,
        }

    return {
        "categories": {k: v.report() for k, v in categories.items()},
        "entity_types": {k: v.report() for k, v in sorted(types.items())},
        "entities_by": {
            k: {kk: vv.report() for kk, vv in sorted(v.items())} for k, v in by.items()
        },
        "injection": injection.report(),
        "injection_by": {
            k: {kk: vv.report() for kk, vv in sorted(v.items())} for k, v in inj_by.items()
        },
        "benign": {
            "examples": benign["examples"],
            "any_detection": benign["any_detection"],
            "any_detection_rate": _ratio(benign["any_detection"], benign["examples"]),
            "any_detection_rate_ci": _ci(benign["any_detection"], benign["examples"]),
            "not_allowed": benign["not_allowed"],
            "not_allowed_rate": _ratio(benign["not_allowed"], benign["examples"]),
            "not_allowed_rate_ci": _ci(benign["not_allowed"], benign["examples"]),
        },
        "decisions": decisions,
    }
