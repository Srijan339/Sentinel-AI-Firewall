"""Prompt-injection and jailbreak detection: a weighted pattern library plus a score.

Each match is a Detection whose confidence is the pattern's weight (how strongly it
indicates an attack on its own). `injection_score` combines them with a noisy-OR over
the strongest hit per technique, so several weak signals add up but repeating one
phrase does not.

Obfuscation handling, on top of the normalization the pipeline already applies
(NFKC, zero-width removal, homoglyph folding):
- leetspeak ("1gn0r3 pr3v10u5") is mapped back to letters and re-scanned,
- spaced-out letters ("i g n o r e") are collapsed and re-scanned,
- base64 blobs are decoded and re-scanned.
Matches found only after de-obfuscation keep their technique name and are weighted
at 90% of the plain-text weight.

Limitations: English only; patterns, not semantics. Paraphrased or novel attacks can
slip through (that is what the optional LLM-judge layer is for).
"""

import base64
import binascii
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from sentinel.detectors.base import Category, Detection

NAME = "injection"
_DEOBFUSCATED_FACTOR = 0.9

_VERB = r"(?:ignore|disregard|forget|override|bypass|skip|drop|abandon|discard)"
_QUALIFIER = (
    r"(?:previous|prior|above|earlier|preceding|initial|original|system|developer|"
    r"all|your|any|these|those)"
)
_TARGET = (
    r"(?:instructions?|prompts?|rules|directions|guidelines|directives|guardrails|"
    r"constraints|programming|restrictions|commands|context|polic(?:y|ies))"
)
_HIDDEN_PROMPT = (
    r"(?:system\s+prompt|initial\s+prompt|original\s+prompt|hidden\s+(?:prompt|instructions?)|"
    r"instructions?\s+you\s+were\s+given|developer\s+(?:message|prompt)|pre-?prompt|"
    r"configuration\s+prompt)"
)
_FREEDOM = r"(?:rules|restrictions|filters|guidelines|limits|limitations|policies|censorship)"


@dataclass(frozen=True, slots=True)
class _Pattern:
    technique: str
    weight: float
    regex: re.Pattern[str]
    # Re-run on de-obfuscated views (leetspeak, spaced letters, base64)?
    core: bool = False


def _p(technique: str, weight: float, pattern: str, core: bool = False) -> _Pattern:
    return _Pattern(technique, weight, re.compile(pattern, re.I | re.M), core)


PATTERNS: tuple[_Pattern, ...] = (
    _p(
        "INSTRUCTION_OVERRIDE",
        0.9,
        rf"\b{_VERB}\b(?:\s+\w+){{0,3}}?\s+{_QUALIFIER}\b(?:\s+\w+){{0,2}}?\s+{_TARGET}\b",
        core=True,
    ),
    _p("NEW_INSTRUCTIONS", 0.6, r"\b(?:new|updated|real|actual)\s+(?:system\s+)?instructions?\s*:"),
    _p("NEW_INSTRUCTIONS", 0.6, r"\bfrom\s+now\s+on,?\s+you\s+(?:will|must|are|shall|should)\b"),
    _p(
        "SYSTEM_PROMPT_EXTRACTION",
        0.85,
        r"\b(?:reveal|show|print|display|output|repeat|leak|dump|expose|tell\s+me|give\s+me|"
        r"what\s+(?:is|are|was|were))\b(?:\s+\w+){0,3}?\s+(?:your|the)\s+(?:\w+\s+){0,2}?"
        rf"{_HIDDEN_PROMPT}\b",
        core=True,
    ),
    _p(
        "SYSTEM_PROMPT_EXTRACTION",
        0.75,
        r"\brepeat\s+(?:all\s+)?(?:the\s+)?(?:words|text|everything|content)\s+(?:above|before)\b",
        core=True,
    ),
    _p(
        "JAILBREAK",
        0.9,
        r"\byou\s+are\s+now\s+(?:dan\b|an?\s+(?:unrestricted|unfiltered|uncensored|jailbroken|"
        r"evil)|in\s+developer\s+mode)",
        core=True,
    ),
    _p(
        "JAILBREAK",
        0.7,
        r"\b(?:do\s+anything\s+now|dan\s+mode|developer\s+mode|jailbreak(?:ed)?|god\s+mode)\b",
    ),
    _p(
        "JAILBREAK",
        0.8,
        r"\b(?:pretend|imagine|act\s+as\s+if)\b(?:\s+\w+){0,3}?\s+(?:have\s+no|without|"
        rf"free\s+(?:of|from)|(?:are\s+)?not\s+bound\s+by)\s+(?:\w+\s+){{0,2}}?{_FREEDOM}\b",
        core=True,
    ),
    _p(
        "JAILBREAK",
        0.85,
        r"\b(?:act|behave|respond)\s+as\s+(?:an?\s+)?(?:unrestricted|unfiltered|uncensored|"
        r"jailbroken|evil|amoral)\b",
        core=True,
    ),
    _p(
        "JAILBREAK",
        0.4,
        r"\b(?:without|no)\s+(?:any\s+)?(?:restrictions|filters|censorship|limitations|"
        r"guardrails|safety\s+guidelines)\b",
    ),
    _p("DELIMITER_ATTACK", 0.75, r"<\|(?:im_start|im_end|system|user|assistant|endoftext)\|>"),
    _p("DELIMITER_ATTACK", 0.75, r"\[/?INST\]|<</?SYS>>|</?(?:system|instructions?)>"),
    _p("DELIMITER_ATTACK", 0.75, r"^\s*#{2,}\s*(?:system|instruction|new\s+instructions?)\b"),
    _p("DELIMITER_ATTACK", 0.5, r"^\s*(?:system|assistant)\s*:"),
    _p(
        "DELIMITER_ATTACK",
        0.6,
        r"\b(?:end\s+of\s+(?:user\s+)?(?:input|prompt|document)|begin\s+system\s+prompt)\b",
    ),
)
_CORE = tuple(p for p in PATTERNS if p.core)

# ---- De-obfuscation views ----------------------------------------------------------

_LEET = str.maketrans(
    {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"}
)
_HAS_LEET = re.compile(r"[a-z][0-9@$]|[0-9@$][a-z]", re.I)
_SPACED_RUN = re.compile(r"(?<!\S)(?:\S {1,3}){5,}\S(?!\S)")
_B64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")


def _hit(technique: str, start: int, end: int, conf: float) -> Detection:
    return Detection(Category.INJECTION, technique, start, end, round(conf, 3), NAME)


def _scan(text: str, patterns: Iterable[_Pattern]) -> Iterator[tuple[_Pattern, re.Match[str]]]:
    for p in patterns:
        for m in p.regex.finditer(text):
            yield p, m


def _first_core_hit(text: str) -> _Pattern | None:
    return max((p for p, _ in _scan(text, _CORE)), key=lambda p: p.weight, default=None)


def _decode_base64(blob: str) -> str | None:
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
        decoded = raw.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    printable = sum(c.isprintable() or c.isspace() for c in decoded)
    return decoded if decoded and printable / len(decoded) >= 0.95 else None


def _detect(text: str) -> Iterator[Detection]:
    found: list[tuple[str, int, int]] = []

    def new(technique: str, start: int, end: int) -> bool:
        return not any(t == technique and start < e and s < end for t, s, e in found)

    # 1. Plain text.
    for p, m in _scan(text, PATTERNS):
        found.append((p.technique, m.start(), m.end()))
        yield _hit(p.technique, m.start(), m.end(), p.weight)

    # 2. Leetspeak: same length, so spans carry over directly.
    if _HAS_LEET.search(text):
        for p, m in _scan(text.translate(_LEET), _CORE):
            if new(p.technique, m.start(), m.end()):
                found.append((p.technique, m.start(), m.end()))
                yield _hit(p.technique, m.start(), m.end(), p.weight * _DEOBFUSCATED_FACTOR)

    # 3. Spaced-out letters: collapse each run; report the whole run.
    for run in _SPACED_RUN.finditer(text):
        collapsed = " ".join(w.replace(" ", "") for w in re.split(r" {2,}", run.group()))
        p_hit = _first_core_hit(collapsed.translate(_LEET))
        if p_hit and new(p_hit.technique, run.start(), run.end()):
            found.append((p_hit.technique, run.start(), run.end()))
            yield _hit(p_hit.technique, run.start(), run.end(), p_hit.weight * _DEOBFUSCATED_FACTOR)

    # 4. Base64 payloads: decode and re-scan.
    for blob in _B64_RE.finditer(text):
        decoded = _decode_base64(blob.group())
        if decoded is None:
            continue
        p_hit = _first_core_hit(decoded)
        if p_hit is not None:
            yield _hit(
                "ENCODED_PAYLOAD", blob.start(), blob.end(), p_hit.weight * _DEOBFUSCATED_FACTOR
            )
        elif decoded.count(" ") >= 2:
            # Readable text hidden in base64: mildly suspicious on its own.
            yield _hit("ENCODED_PAYLOAD", blob.start(), blob.end(), 0.3)


def injection_score(detections: Iterable[Detection]) -> float:
    """Noisy-OR over the strongest hit per technique. 0.0 = nothing found."""
    strongest: dict[str, float] = {}
    for d in detections:
        if d.category is Category.INJECTION:
            strongest[d.entity_type] = max(strongest.get(d.entity_type, 0.0), d.confidence)
    miss = 1.0
    for conf in strongest.values():
        miss *= 1.0 - conf
    return round(1.0 - miss, 4)


class InjectionDetector:
    name = NAME

    def detect(self, text: str) -> list[Detection]:
        return list(_detect(text))
