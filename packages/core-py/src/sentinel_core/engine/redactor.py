"""Reversible redaction.

Sensitive spans become tokens such as <CARD_1> before text reaches the LLM; the real
values are kept in a per-request Vault and put back into the LLM's reply with
`restore`. The Vault never exposes values in repr/str and refuses to be pickled, so it
cannot end up in logs, caches or the audit store by accident.
"""

import re
from collections.abc import Iterable
from itertools import pairwise
from typing import NoReturn

from sentinel_core.detectors.base import Category, Detection

TOKEN_LABELS: dict[str, str] = {
    "CREDIT_CARD": "CARD",
    "PHONE_NUMBER": "PHONE",
    "DATE_OF_BIRTH": "DOB",
    "MEDICAL_RECORD_NUMBER": "MRN",
    "ICD10_CODE": "ICD10",
    "SECRET_ASSIGNMENT": "SECRET",
    "HIGH_ENTROPY_STRING": "SECRET",
}
_TOKEN_RE = re.compile(r"<[A-Z][A-Z0-9_]*_\d+>")


def token_label(entity_type: str) -> str:
    return TOKEN_LABELS.get(entity_type, entity_type)


class Vault:
    """Token <-> original value mapping for ONE request. Never log or persist it."""

    __slots__ = ("_by_token", "_by_value", "_counters", "_reserved")

    def __init__(self) -> None:
        self._by_token: dict[str, str] = {}
        self._by_value: dict[tuple[str, str], str] = {}
        self._counters: dict[str, int] = {}
        self._reserved: set[str] = set()

    def reserve_existing(self, text: str) -> None:
        """Never issue a token that already appears literally in the input."""
        self._reserved.update(_TOKEN_RE.findall(text))

    def reserve(self, tokens: Iterable[str]) -> None:
        """Never issue these tokens (e.g. ones another vault already issued)."""
        self._reserved.update(tokens)

    def issued_tokens(self) -> frozenset[str]:
        """The tokens this vault issued. Tokens only, never the values behind them."""
        return frozenset(self._by_token)

    def token_for(self, label: str, value: str) -> str:
        key = (label, value)
        if key in self._by_value:
            return self._by_value[key]
        n = self._counters.get(label, 0)
        while True:
            n += 1
            token = f"<{label}_{n}>"
            if token not in self._reserved:
                break
        self._counters[label] = n
        self._by_value[key] = token
        self._by_token[token] = value
        return token

    def __len__(self) -> int:
        return len(self._by_token)

    def __repr__(self) -> str:
        n = len(self)
        return f"Vault({n} {'entry' if n == 1 else 'entries'}, values hidden)"

    def __reduce__(self) -> NoReturn:
        raise TypeError("Vault holds raw sensitive values and must not be serialized")


def redact(text: str, detections: Iterable[Detection], vault: Vault) -> str:
    """Replace each detection's span (original-text offsets) with a vault token.

    Injection detections are skipped: an attack is blocked or allowed, not masked.
    """
    spans = sorted(
        (d for d in detections if d.category is not Category.INJECTION), key=lambda d: d.start
    )
    for prev, cur in pairwise(spans):
        if cur.start < prev.end:
            raise ValueError(f"overlapping spans: {prev.entity_type} and {cur.entity_type}")

    vault.reserve_existing(text)
    parts: list[str] = []
    cursor = 0
    for d in spans:  # left to right, so numbering follows reading order
        parts.append(text[cursor : d.start])
        parts.append(vault.token_for(token_label(d.entity_type), text[d.start : d.end]))
        cursor = d.end
    parts.append(text[cursor:])
    return "".join(parts)


def restore(text: str, vault: Vault) -> str:
    """Put real values back. Tokens this vault did not issue are left untouched."""
    return _TOKEN_RE.sub(lambda m: vault._by_token.get(m.group(), m.group()), text)
