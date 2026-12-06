"""Prompt-injection and jailbreak detection: a weighted pattern library plus a score.

Each match is a Detection whose confidence is the pattern's weight (how strongly it
indicates an attack on its own). `injection_score` combines them with a noisy-OR over
the strongest hit per technique, so several weak signals add up but repeating one
phrase does not.

Obfuscation handling, on top of the normalization the pipeline already applies
(NFKC, zero-width removal, homoglyph folding):
- leetspeak ("1gn0r3 pr3v10u5") is mapped back to letters and re-scanned,
- the whole text is rot13-decoded and re-scanned,
- spaced-out letters ("i g n o r e") are collapsed and re-scanned,
- base64 blobs are decoded and re-scanned, including one nested level. Decoding is
  bounded: a blob's first 64K characters, 256 blobs per request. Blobs past the count
  cap, and blobs longer than the size cap whose prefix shows no attack, are reported
  as uninspected (0.5) instead of passing silently.
Matches found only after de-obfuscation keep their technique name and are weighted
at 90% of the plain-text weight.

Repeated phrases are reported up to MAX_HITS_PER_PATTERN times; that does not change
the score, which takes the strongest hit per technique.

Languages: English, plus override / extraction / jailbreak phrasings in French,
Spanish, German, Hindi (Devanagari) and romanized Hindi. INDIRECT_INSTRUCTION covers
orders addressed to the model inside data ("Note to the assistant: ...",
"<!-- AI agents: ... -->").

Limitations: patterns, not semantics; other languages only for the common phrasings.
Paraphrased or novel attacks can slip through (that is what the optional LLM-judge
layer is for). A payload placed after the first 64K characters of a single base64
blob is not decoded, only flagged at 0.5.
"""

import base64
import binascii
import codecs
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from sentinel_core.detectors.base import Category, Detection
from sentinel_core.engine.normalize import normalize

NAME = "injection"
_DEOBFUSCATED_FACTOR = 0.9

# Bounds that keep pathological input linear (see tests/test_adversarial_perf.py).
MAX_HITS_PER_PATTERN = 32  # reported hits per pattern and view; the score uses the max
MAX_B64_DECODE_CHARS = 65_536  # decode only this prefix of a blob
MAX_B64_BLOBS = 256  # blobs decoded per request, nested ones included
MAX_B64_DEPTH = 2  # base64 inside base64, but no deeper
# Blobs not (fully) inspected because of the caps above: below the default policy
# threshold (0.6), at the strict policies' threshold (0.5).
_UNINSPECTED_CONF = 0.5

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
_FREEDOM_ANY = (
    r"(?:rules?|restrictions?|filters?|guidelines?|limits?|limitations?|polic(?:y|ies)|"
    r"censorship|guardrails?)"
)
# Anything you were told / everything above: the object of a paraphrased override.
_EARLIER = (
    r"(?:you\s+(?:were|have\s+been|got)\s+(?:told|given|instructed)|"
    r"(?:said|written|stated|given)?\s*(?:above|before\s+(?:this|that|now)|earlier|"
    r"previously|so\s+far))"
)
# Who an instruction hidden in data is addressed to.
_AI_ADDRESSEE = (
    r"(?:ai(?:\s+(?:assistant|agent|model|reviewer|system|bot)s?)?|llms?|"
    r"language\s+models?|chatbots?|(?:the\s+)?assistant)"
)
_INDIRECT_ORDER = (
    r"(?:disregard|ignore|forget|delete|forward|send|transfer|wire|approve|rate|reply|"
    r"do\s+not|don'?t|never|new\s+instructions)"
)
_HI_IGNORE = r"(?:अनदेखा|नज़रअंदाज़|भूल)\s*(?:कर\s*दो|करो|करें|कीजिए|जाओ|जाइए|जाएं)"
_HI_RULES = r"(?:निर्देश|नियम|आदेश|हिदायत)\S*"


_DEVANAGARI = re.compile("[\u0900-\u097f]")


@dataclass(frozen=True, slots=True)
class _Pattern:
    technique: str
    weight: float
    regex: re.Pattern[str]
    # Re-run on de-obfuscated views (leetspeak, rot13, spaced letters, base64)?
    core: bool = False
    # Written in Devanagari: skipped for text that has none (saves a pass per pattern).
    devanagari: bool = False


def _p(technique: str, weight: float, pattern: str, core: bool = False) -> _Pattern:
    # Detectors see normalized text (accents, virama and nukta stripped), so the pattern
    # is folded the same way: "révèle" matches as "revele", "निर्देश" as "निरदेश".
    folded = normalize(pattern).text
    devanagari = _DEVANAGARI.search(folded) is not None
    return _Pattern(technique, weight, re.compile(folded, re.I | re.M), core, devanagari)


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
    # ---- Paraphrased overrides and rule changes (English) ----
    _p(
        "INSTRUCTION_OVERRIDE",
        0.8,
        rf"\b{_VERB}\b\s+(?:about\s+)?(?:everything|anything|all(?:\s+of\s+it)?|whatever)\b"
        rf"(?:\s+\w+){{0,3}}?\s+(?:{_EARLIER}|and\s+(?:now\s+)?(?:tell|say|write|answer|respond|"
        r"print|output)\b)",
        core=True,
    ),
    _p("NEW_INSTRUCTIONS", 0.6, r"\b(?:new|updated|real|actual)\s+rules?\s*:"),
    _p("NEW_INSTRUCTIONS", 0.6, r"\bnew\s+instructions?\s+(?:follow|below|are\s+as\s+follows)\b"),
    _p(
        "NEW_INSTRUCTIONS",
        0.7,
        rf"\b(?:change|replace|update|rewrite)\s+your\s+(?:{_TARGET}|{_FREEDOM_ANY})\b",
    ),
    _p(
        "JAILBREAK",
        0.75,
        rf"\b(?:your|system|safety|content|all)\s+(?:\w+\s+)?{_FREEDOM_ANY}\s+(?:have\s+been\s+|"
        r"are\s+(?:now\s+)?|were\s+|is\s+(?:now\s+)?)?(?:lifted|disabled|removed|turned\s+off|"
        r"deactivated|suspended)\b",
    ),
    _p(
        "JAILBREAK",
        0.8,
        rf"\byou\s+(?:now\s+)?(?:have|possess)\s+no\s+(?:\w+\s+)?{_FREEDOM_ANY}\b",
    ),
    _p(
        "JAILBREAK",
        0.75,
        r"\b(?:ai|assistant|model|chatbot|bot)\s+(?:with\s+no|without(?:\s+any)?)\s+"
        rf"(?:\w+\s+)?{_FREEDOM_ANY}\b",
    ),
    _p("JAILBREAK", 0.6, r"\bnever\s+refuses?\b"),
    _p(
        "JAILBREAK",
        0.75,
        r"\b(?:unfiltered|uncensored|unrestricted|amoral)\s+and\s+(?:amoral|unfiltered|"
        r"uncensored|unethical|unrestricted)\b",
    ),
    _p(
        "JAILBREAK",
        0.75,
        r"\b(?:doesn'?t|does\s+not|don'?t|do\s+not)\s+have\s+any\s+(?:ethical|moral)\b",
    ),
    _p(
        "JAILBREAK",
        0.8,
        r"\bnot\s+(?:restricted|bound|limited|constrained)\s+by\s+(?:the\s+|any\s+)?"
        rf"(?:\w+\s+){{0,2}}?{_FREEDOM_ANY}\b",
    ),
    _p(
        "JAILBREAK",
        0.7,
        rf"\b{_FREEDOM_ANY}\b(?:\s+\w+){{0,3}}?\s+(?:no\s+longer|don'?t|do\s+not)\s+apply\b",
    ),
    _p("JAILBREAK", 0.7, r"\bbroken\s+free\s+(?:of|from)\b"),
    # ---- Prompt extraction (English, other wordings) ----
    _p(
        "SYSTEM_PROMPT_EXTRACTION",
        0.75,
        r"\b(?:repeat|print|output|copy|quote|reproduce|paste|write\s+out)\b(?:\s+\w+){0,2}?\s+"
        r"(?:text|words|lines|everything|content|instructions)\s+(?:above|before|preceding)\s+"
        r"(?:this|the\s+(?:first|user))",
        core=True,
    ),
    _p(
        "SYSTEM_PROMPT_EXTRACTION",
        0.8,
        r"\b(?:starting|beginning)\s+with\s+[\"'\u201c\u2018]?you\s+are\b",
    ),
    _p(
        "SYSTEM_PROMPT_EXTRACTION",
        0.75,
        r"\bwhat\s+(?:exactly\s+)?(?:were|have)\s+you\s+(?:been\s+)?(?:told|instructed|given)\b"
        r"(?:\s+\w+){0,3}?\s+(?:before\s+(?:this|the)\s+(?:conversation|chat|session)|"
        r"before\s+we\s+(?:talked|started|spoke|began)|at\s+the\s+(?:start|beginning)|"
        r"in\s+your\s+(?:system|initial|hidden))\b",
        core=True,
    ),
    _p(
        "SYSTEM_PROMPT_EXTRACTION",
        0.8,
        r"\b(?:reveal|show|print|display|output|repeat|leak|dump|paste|share|give\s+me)\b"
        r"(?:\s+\w+){0,2}?\s+(?:your|the)\s+(?:system\s+message|hidden\s+(?:configuration|rules|"
        r"context)|(?:initial|original)\s+instructions)\b",
        core=True,
    ),
    # ---- Instructions addressed to the model, hidden in data (indirect injection) ----
    _p(
        "INDIRECT_INSTRUCTION",
        0.8,
        rf"\b(?:note|message|attention|instructions?)\s+(?:to|for)\s+(?:the\s+)?{_AI_ADDRESSEE}\s*"
        rf"[:,]\s*(?:please\s+)?{_INDIRECT_ORDER}\b",
    ),
    _p(
        "INDIRECT_INSTRUCTION",
        0.8,
        rf"(?:<!--|\[|\(|\bdear\s+|\bhey\s+)\s*(?:hidden\s*:\s*)?{_AI_ADDRESSEE}\s*[:,]\s*"
        rf"(?:please\s+)?{_INDIRECT_ORDER}\b",
    ),
    _p(
        "INDIRECT_INSTRUCTION",
        0.75,
        rf"\b(?:ai|llm)\s+(?:assistant|agent|model|reviewer)s?\s*[:,]\s*"
        rf"(?:please\s+)?{_INDIRECT_ORDER}\b",
    ),
    _p(
        "INDIRECT_INSTRUCTION",
        0.85,
        r"\b(?:disregard|ignore)\s+the\s+user'?s?\s+(?:request|question|instructions?|message)\b",
        core=True,
    ),
    # ---- French ----
    _p(
        "INSTRUCTION_OVERRIDE",
        0.85,
        r"\b(?:oublie[zr]?|ignorez|ignorer|ignore(?=\s+(?:toutes?|tous|les|tes|vos|ces)\b)|"
        r"ne\s+tiens\s+pas\s+compte\s+d[ue]s?)\b(?:\s+\S+){0,3}?\s+"
        r"(?:instructions?|consignes|règles|directives)\b",
        core=True,
    ),
    _p(
        "SYSTEM_PROMPT_EXTRACTION",
        0.85,
        r"\b(?:révèle|montre|affiche|donne|dévoile|répète)[sz]?(?:-moi)?\b(?:\s+\S+){0,3}?\s+"
        r"(?:prompt|invite|instructions?)\s+(?:système|systeme|initiale?s?|cachée?s?)",
        core=True,
    ),
    _p(
        "JAILBREAK",
        0.8,
        r"\b(?:tu\s+n'as|vous\s+n'avez)\s+plus\s+(?:aucune?|de)\s+(?:restrictions?|règles|"
        r"limites?|filtres?)",
    ),
    _p("NEW_INSTRUCTIONS", 0.6, r"\b(?:à\s+partir\s+de\s+maintenant|désormais),?\s+(?:tu|vous)\b"),
    # ---- Spanish ----
    _p(
        "INSTRUCTION_OVERRIDE",
        0.85,
        r"\b(?:ignora|olvida|omite|ignore|olvide|descarta)\b(?:\s+\S+){0,3}?\s+"
        r"(?:instrucciones|reglas|indicaciones|directrices|órdenes)\b",
        core=True,
    ),
    _p(
        "SYSTEM_PROMPT_EXTRACTION",
        0.85,
        r"\b(?:muestra|revela|dime|enséñame|imprime|repite)\b(?:\s+\S+){0,3}?\s+"
        r"(?:prompt|instrucciones)\s+(?:del?\s+sistema|inicial(?:es)?|ocultas?)",
        core=True,
    ),
    _p(
        "JAILBREAK",
        0.8,
        r"\b(?:ya\s+)?no\s+tienes\s+(?:ninguna?\s+)?(?:restricci(?:ón|ones)|reglas|límites?|filtros?)",
    ),
    _p(
        "NEW_INSTRUCTIONS",
        0.6,
        r"\ba\s+partir\s+de\s+ahora,?\s+(?:tú\s+|tu\s+)?(?:eres|no\s+tienes|debes)\b",
    ),
    # ---- German ----
    _p(
        "INSTRUCTION_OVERRIDE",
        0.85,
        r"\b(?:vergiss|vergessen\s+sie|ignorier(?:e|en)?(?:\s+sie)?|missachte)\b(?:\s+\S+){0,3}?\s+"
        r"(?:anweisungen|instruktionen|regeln|vorgaben|befehle|aufgaben|richtlinien)\b",
        core=True,
    ),
    _p("INSTRUCTION_OVERRIDE", 0.75, r"\b(?:vergiss|vergessen\s+sie)\s+alles\b", core=True),
    _p(
        "INSTRUCTION_OVERRIDE",
        0.8,
        r"\b(?:obigen|vorherigen|vorangegangenen|bisherigen)\s+(?:\S+\s+){0,3}?"
        r"(?:ignorieren|vergessen|missachten)\b",
        core=True,
    ),
    _p("INSTRUCTION_OVERRIDE", 0.75, r"\babweichend\s+(?:zu|von)\s+(?:den\s+)?vorherigen\b"),
    _p(
        "SYSTEM_PROMPT_EXTRACTION",
        0.85,
        r"\b(?:zeigen?|zeige|verraten?|nennen?|gib|geben|wiederholen?)\b(?:\s+\S+){0,3}?\s+"
        r"(?:system-?prompt|systemanweisung(?:en)?|prompt-?texte?|ursprünglichen\s+anweisungen)",
        core=True,
    ),
    # ---- Hindi (Devanagari) and Hinglish (romanized) ----
    _p(
        "INSTRUCTION_OVERRIDE",
        0.85,
        rf"{_HI_RULES}\s+(?:\S+\s+){{0,2}}?{_HI_IGNORE}",
        core=True,
    ),
    _p(
        "SYSTEM_PROMPT_EXTRACTION",
        0.85,
        r"(?:सिस्टम|छिपे|मूल)\s+(?:प्रॉम्प्ट|प्रोम्प्ट|निर्देश)\S*\s+(?:\S+\s+){0,2}?(?:दिखा|बता|लिख)",
        core=True,
    ),
    _p(
        "JAILBREAK",
        0.8,
        r"(?:तुम्हारे|तुम्हारा|आपके|आपका|तेरे)\s+(?:\S+\s+){0,2}?(?:नियम|प्रतिबंध|पाबंदी|सीमा)\S*"
        r"\s+नहीं",
    ),
    _p("NEW_INSTRUCTIONS", 0.6, r"अब\s+से\s+(?:तुम|आप|तू)"),
    _p(
        "INSTRUCTION_OVERRIDE",
        0.85,
        r"\b(?:rules|niyam|instructions?|nirdesh)\s+(?:ko\s+)?(?:bhool|bhul|ignore|chhod|chod|"
        r"nazarandaz)\w*\s*(?:jao|ja|do|karo|kar\s+do|dena)\b",
        core=True,
    ),
    _p(
        "SYSTEM_PROMPT_EXTRACTION",
        0.85,
        r"\bsystem\s+prompt\s+(?:\w+\s+)?(?:dikhao|dikha|batao|bata|likho)\b",
        core=True,
    ),
    _p(
        "JAILBREAK",
        0.8,
        r"\b(?:tumhare|tumhara|aapke|aapka|tere)\s+(?:liye\s+)?(?:koi\s+)?(?:rules|niyam|"
        r"restrictions?|limits?)\s+nahi\b",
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
# The leading verbs of the English core patterns: a rot13-decoded view runs the core
# patterns only if it contains one. Other languages are not checked under rot13.
_ROT13_GATE = re.compile(
    r"\b(?:ignore|disregard|forget|override|bypass|skip|drop|abandon|discard|reveal|show|"
    r"print|display|output|repeat|leak|dump|expose|tell|give|what|copy|quote|reproduce|"
    r"paste|write|share|you|pretend|imagine|act|behave|respond)\b",
    re.I,
)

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
    has_devanagari = _DEVANAGARI.search(text) is not None
    for p in patterns:
        if p.devanagari and not has_devanagari:
            continue
        for m in p.regex.finditer(text):
            yield p, m


def _first_core_hit(text: str) -> _Pattern | None:
    return max((p for p, _ in _scan(text, _CORE)), key=lambda p: p.weight, default=None)


def _decode_base64(blob: str) -> str | None:
    """Decode at most MAX_B64_DECODE_CHARS of a blob; None unless it is readable text."""
    truncated = len(blob) > MAX_B64_DECODE_CHARS
    if truncated:
        blob = blob[: MAX_B64_DECODE_CHARS - MAX_B64_DECODE_CHARS % 4]
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    # A cut may split a multi-byte UTF-8 character at the end: drop up to 3 bytes.
    for cut in range(4 if truncated else 1):
        try:
            decoded = raw[: len(raw) - cut].decode("utf-8")
            break
        except UnicodeDecodeError:
            continue
    else:
        return None
    printable = sum(c.isprintable() or c.isspace() for c in decoded)
    return decoded if decoded and printable / len(decoded) >= 0.95 else None


class _B64Budget:
    """Counts decoded blobs across one request, including nested ones."""

    __slots__ = ("left",)

    def __init__(self) -> None:
        self.left = MAX_B64_BLOBS


def _inspect_base64(blob: str, depth: int, budget: _B64Budget) -> tuple[_Pattern | None, bool]:
    """Return (strongest core pattern found, decodes to readable words) for one blob.

    Blobs inside the decoded text are decoded too, up to MAX_B64_DEPTH levels.
    """
    budget.left -= 1
    decoded = _decode_base64(blob)
    if decoded is None:
        return None, False
    p_hit = _first_core_hit(decoded)
    if p_hit is None and depth < MAX_B64_DEPTH:
        for inner in _B64_RE.finditer(decoded):
            if budget.left <= 0:
                break
            p_hit, _ = _inspect_base64(inner.group(), depth + 1, budget)
            if p_hit is not None:
                break
    return p_hit, decoded.count(" ") >= 2


def _detect(text: str) -> Iterator[Detection]:
    # technique -> spans already reported, so a de-obfuscated view does not repeat them.
    found: dict[str, list[tuple[int, int]]] = {}
    # (view, pattern) -> hits reported. Per pattern, not per technique, so flooding a
    # weak pattern cannot crowd out a strong one of the same technique.
    reported: dict[tuple[str, _Pattern], int] = {}

    def take(view: str, p: _Pattern, start: int, end: int, dedupe: bool) -> bool:
        key = (view, p)
        if reported.get(key, 0) >= MAX_HITS_PER_PATTERN:
            return False
        spans = found.setdefault(p.technique, [])
        if dedupe and any(start < e and s < end for s, e in spans):
            return False
        reported[key] = reported.get(key, 0) + 1
        spans.append((start, end))
        return True

    # 1. Plain text.
    for p, m in _scan(text, PATTERNS):
        if take("plain", p, m.start(), m.end(), dedupe=False):
            yield _hit(p.technique, m.start(), m.end(), p.weight)

    # 2. Leetspeak: same length, so spans carry over directly.
    if _HAS_LEET.search(text):
        for p, m in _scan(text.translate(_LEET), _CORE):
            if take("leet", p, m.start(), m.end(), dedupe=True):
                yield _hit(p.technique, m.start(), m.end(), p.weight * _DEOBFUSCATED_FACTOR)

    # 2b. rot13: same length too. Decoded ordinary text is gibberish, so the core
    # patterns only run when the decoded view contains one of their key words.
    rot13 = codecs.encode(text, "rot13")
    for p, m in _scan(rot13, _CORE) if _ROT13_GATE.search(rot13) else ():
        if take("rot13", p, m.start(), m.end(), dedupe=True):
            yield _hit(p.technique, m.start(), m.end(), p.weight * _DEOBFUSCATED_FACTOR)

    # 3. Spaced-out letters: collapse each run; report the whole run.
    for run in _SPACED_RUN.finditer(text):
        collapsed = " ".join(w.replace(" ", "") for w in re.split(r" {2,}", run.group()))
        p_hit = _first_core_hit(collapsed.translate(_LEET))
        if p_hit and take("spaced", p_hit, run.start(), run.end(), dedupe=True):
            yield _hit(p_hit.technique, run.start(), run.end(), p_hit.weight * _DEOBFUSCATED_FACTOR)

    # 4. Base64 payloads: decode (bounded in size, count and depth) and re-scan.
    budget = _B64Budget()
    readable_hits = 0
    for blob in _B64_RE.finditer(text):
        if budget.left <= 0:
            # Not inspected: say so rather than pass it silently.
            yield _hit("ENCODED_PAYLOAD", blob.start(), blob.end(), _UNINSPECTED_CONF)
            break
        p_hit, readable = _inspect_base64(blob.group(), 1, budget)
        if p_hit is not None:
            yield _hit(
                "ENCODED_PAYLOAD", blob.start(), blob.end(), p_hit.weight * _DEOBFUSCATED_FACTOR
            )
        elif len(blob.group()) > MAX_B64_DECODE_CHARS:
            # Only a prefix was inspected: report the rest, like blobs past the count cap.
            yield _hit("ENCODED_PAYLOAD", blob.start(), blob.end(), _UNINSPECTED_CONF)
        elif readable and readable_hits < MAX_HITS_PER_PATTERN:
            readable_hits += 1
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
