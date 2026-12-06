"""The detection pipeline: normalize -> run detectors -> map spans back -> resolve
overlaps -> score -> decide -> redact.

Fail closed: a detector that raises is recorded as a DetectorError (type name only)
and the policy's `on_detector_error` decides; the request is never silently passed
through as if it had been scanned.
"""

from bisect import bisect_right
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field, replace
from time import perf_counter

from sentinel_core.detectors.base import Category, Detection, Detector
from sentinel_core.engine.normalize import normalize
from sentinel_core.engine.policy import Decision, Policy, PolicyAction, decide
from sentinel_core.engine.redactor import Vault, redact
from sentinel_core.engine.results import DetectorError, ScanResult, StageTiming
from sentinel_core.engine.scoring import RiskAssessment, score

__all__ = ["Analysis", "DetectorError", "ScanResult", "StageTiming", "analyze", "scan"]


def _ms_since(t0: float) -> float:
    return round((perf_counter() - t0) * 1000, 3)


def resolve_overlaps(detections: Iterable[Detection]) -> tuple[Detection, ...]:
    """Keep the strongest of overlapping data hits (confidence, then length).

    Injection hits are kept as they are: they mark attacks, not spans to redact, and
    must not hide PII sitting inside the same sentence.
    """
    data = [d for d in detections if d.category is not Category.INJECTION]
    injection = [d for d in detections if d.category is Category.INJECTION]
    kept: list[Detection] = []
    # Kept spans never overlap, so sorted by start they are also sorted by end and a
    # candidate only has to be checked against its two neighbours (O(n log n), not n^2).
    starts: list[int] = []
    ends: list[int] = []
    for d in sorted(data, key=lambda d: (-d.confidence, -(d.end - d.start), d.start)):
        i = bisect_right(starts, d.start)
        if (i > 0 and ends[i - 1] > d.start) or (i < len(starts) and starts[i] < d.end):
            continue
        starts.insert(i, d.start)
        ends.insert(i, d.end)
        kept.append(d)
    return tuple(sorted(kept, key=lambda d: d.start)) + tuple(
        sorted(injection, key=lambda d: d.start)
    )


def scan(text: str, detectors: Sequence[Detector]) -> ScanResult:
    t0 = perf_counter()
    norm = normalize(text)
    timings = [StageTiming("normalize", _ms_since(t0))]
    found: list[Detection] = []
    errors: list[DetectorError] = []

    for detector in detectors:
        t = perf_counter()
        try:
            hits = detector.detect(norm.text)
            mapped = [
                replace(h, start=s, end=e)
                for h in hits
                for s, e in [norm.to_original(h.start, h.end)]
            ]
        except Exception as exc:  # any failure must fail closed, never pass through
            errors.append(DetectorError(detector=detector.name, error=type(exc).__name__))
            mapped = []
        timings.append(StageTiming(detector.name, _ms_since(t)))
        found.extend(mapped)

    return ScanResult(
        text=text,
        normalized=norm.text,
        detections=resolve_overlaps(found),
        timings=tuple(timings),
        errors=tuple(errors),
    )


@dataclass(frozen=True, slots=True)
class Analysis:
    scan: ScanResult
    risk: RiskAssessment
    decision: Decision
    # What may be sent to the LLM: original (ALLOW), tokenized (REDACT), None (BLOCK).
    sanitized_text: str | None
    vault: Vault = field(repr=False)


def analyze(
    text: str, policy: Policy, detectors: Sequence[Detector], vault: Vault | None = None
) -> Analysis:
    """Scan, score, decide and (if REDACT) tokenize. Pass a shared `vault` to give
    several texts of one request (e.g. chat messages) consistent tokens."""
    result = scan(text, detectors)
    risk = score(result.detections)
    decision = decide(policy, result, risk)
    vault = vault if vault is not None else Vault()

    sanitized: str | None
    if decision.action is PolicyAction.BLOCK:
        sanitized = None
    elif decision.action is PolicyAction.REDACT:
        sanitized = redact(text, decision.redact, vault)
    else:
        sanitized = text
    return Analysis(result, risk, decision, sanitized, vault)
