"""Credentials: known key formats, private-key blocks, "password=..." style
assignments, and a high-entropy fallback for unknown token formats.

The entropy fallback is deliberately conservative:
- 3 character classes (lower, upper, digit), length >= 20, entropy >= 4.0 bits/char, or
- 2 classes, length >= 32, entropy >= 4.3 bits/char.
Hex strings (git SHAs, UUIDs) top out at 4.0 bits/char and are never flagged.
"""

import base64
import binascii
import math
import re
from collections import Counter
from collections.abc import Iterator

from sentinel_core.detectors.base import Category, Detection

NAME = "secrets"

ENTROPY_THRESHOLD_3_CLASSES = 4.0
ENTROPY_THRESHOLD_2_CLASSES = 4.3

_KNOWN: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("GOOGLE_API_KEY", re.compile(r"AIza[0-9A-Za-z_\-]{35}(?![0-9A-Za-z_\-])")),
    ("ANTHROPIC_API_KEY", re.compile(r"sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{20,}")),
    (
        "OPENAI_API_KEY",
        re.compile(r"sk-(?!ant-)(?:proj-|svcacct-|admin-)?(?=[A-Za-z_\-]*\d)[A-Za-z0-9_\-]{20,}"),
    ),
    ("GITHUB_TOKEN", re.compile(r"gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255}")),
    (
        "AWS_ACCESS_KEY_ID",
        re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}(?![A-Z0-9])"),
    ),
    ("SLACK_TOKEN", re.compile(r"xox[abposr]-[A-Za-z0-9-]{10,}")),
    ("SLACK_WEBHOOK", re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}")),
    ("JWT", re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    (
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"
            r"(?:[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----)?"
        ),
    ),
)
_CONFIDENCE = 0.95

_ASSIGNMENT_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:password|passwd|pwd|secret|client[_-]?secret|secret[_-]?key|"
    r"api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)"
    r"\s*[:=]\s*[\"']?(?P<v>[^\s\"'<>]{8,})",
    re.I,
)
# Reading a secret from config is not a secret: os.environ[...], getenv(...),
# settings.SECRET_VALUE, process.env.API_TOKEN.
_CONFIG_LOOKUP_RE = re.compile(
    r"(?:[A-Za-z_]\w*\.)*[A-Za-z_]\w*\s*[\[(]|(?:[A-Za-z_]\w*\.)+[A-Za-z_]\w*$"
)
# "the wifi password is maple-77-harbor": a value with a digit or symbol, so prose such
# as "the password is incorrect" does not count.
_PROSE_PASSWORD_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:password|passwd|passcode|passphrase)\s+is\s+[\"']?"
    r"(?P<v>(?=[^\s\"'<>,]*[\d!@#$%^&*])[^\s\"'<>,]{6,})",
    re.I,
)
# scheme://user:password@host
_URL_PASSWORD_RE = re.compile(
    r"(?<![A-Za-z0-9+.-])[a-z][a-z0-9+.-]*://[^\s:/@]+:(?P<v>[^\s@/]+)@", re.I
)
_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/=_\-])[A-Za-z0-9+/=_\-]{20,}(?![A-Za-z0-9+/=_\-])")


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def _char_classes(s: str) -> int:
    return sum(
        (any(c.islower() for c in s), any(c.isupper() for c in s), any(c.isdigit() for c in s))
    )


def _looks_random(token: str) -> bool:
    classes = _char_classes(token)
    entropy = shannon_entropy(token)
    if classes == 3:
        return entropy >= ENTROPY_THRESHOLD_3_CLASSES
    return classes == 2 and len(token) >= 32 and entropy >= ENTROPY_THRESHOLD_2_CLASSES


def _is_base64_prose(token: str) -> bool:
    """Base64 that decodes to readable words is encoded text, not a random credential
    (the injection detector inspects it)."""
    try:
        decoded = base64.b64decode(token + "=" * (-len(token) % 4), validate=True).decode("utf-8")
    except (binascii.Error, ValueError):
        return False
    return decoded.count(" ") >= 2 and all(c.isprintable() or c.isspace() for c in decoded)


def _overlaps(start: int, end: int, taken: list[tuple[int, int]]) -> bool:
    return any(start < e and s < end for s, e in taken)


def _hit(entity: str, start: int, end: int, conf: float) -> Detection:
    return Detection(Category.SECRET, entity, start, end, conf, NAME)


def _detect(text: str) -> Iterator[Detection]:
    taken: list[tuple[int, int]] = []
    for entity, regex in _KNOWN:
        for m in regex.finditer(text):
            taken.append((m.start(), m.end()))
            yield _hit(entity, m.start(), m.end(), _CONFIDENCE)
    for regex, conf in (
        (_ASSIGNMENT_RE, 0.85),
        (_URL_PASSWORD_RE, 0.85),
        (_PROSE_PASSWORD_RE, 0.75),
    ):
        for m in regex.finditer(text):
            value = m.group("v").rstrip(".;:!?)")
            start, end = m.start("v"), m.start("v") + len(value)
            if (
                len(value) < 6
                or set(value) <= set("*x.-_")  # masked placeholder
                or _CONFIG_LOOKUP_RE.match(value)
                or _overlaps(start, end, taken)  # already reported as a known format
            ):
                continue
            taken.append((start, end))
            yield _hit("SECRET_ASSIGNMENT", start, end, conf)
    for m in _TOKEN_RE.finditer(text):
        if (
            not _overlaps(m.start(), m.end(), taken)
            and _looks_random(m.group())
            and not _is_base64_prose(m.group())
        ):
            yield _hit("HIGH_ENTROPY_STRING", m.start(), m.end(), 0.6)


class SecretsDetector:
    name = NAME

    def detect(self, text: str) -> list[Detection]:
        return list(_detect(text))
