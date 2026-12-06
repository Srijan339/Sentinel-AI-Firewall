"""The contract every detector implements.

Detectors are pluggable: regex, checksum, secrets, injection, and later the
optional NER and LLM-judge layers all return the same `Detection` objects, so
the pipeline and the UI never need to know which detector fired.
"""

from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol, runtime_checkable


class Category(StrEnum):
    PII = "PII"
    PHI = "PHI"
    FINANCIAL = "FINANCIAL"
    SECRET = "SECRET"  # noqa: S105 - a category label, not a credential
    INJECTION = "INJECTION"


@dataclass(frozen=True, slots=True)
class Detection:
    category: Category
    entity_type: str  # e.g. "AADHAAR", "CREDIT_CARD", "ROLE_OVERRIDE"
    start: int  # span offsets into the normalized text, end exclusive
    end: int
    confidence: float  # 0.0 to 1.0
    detector: str  # name of the detector that fired

    def __post_init__(self) -> None:
        if not 0 <= self.start < self.end:
            raise ValueError(f"invalid span [{self.start}, {self.end})")
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError(f"confidence {self.confidence} not in [0, 1]")


@runtime_checkable
class Detector(Protocol):
    name: str

    def detect(self, text: str) -> list[Detection]: ...
