"""Turn detections into a 0-100 risk score and a RiskLevel.

score = max(data risk, injection risk), where
- data risk = strongest single finding (entity severity x confidence), raised to 85
  when health information appears next to a personal identifier, plus +5 for each
  additional distinct entity type (capped at +15);
- injection risk = injection_score x 100 (noisy-OR over techniques).
"""

from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum

from sentinel_core.detectors.base import Category, Detection
from sentinel_core.detectors.injection import injection_score


class RiskLevel(StrEnum):
    SAFE = "SAFE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return _ORDER.index(self)

    # StrEnum would otherwise compare alphabetically.
    def __lt__(self, other: str) -> bool:
        return self.rank < RiskLevel(other).rank

    def __le__(self, other: str) -> bool:
        return self.rank <= RiskLevel(other).rank

    def __gt__(self, other: str) -> bool:
        return self.rank > RiskLevel(other).rank

    def __ge__(self, other: str) -> bool:
        return self.rank >= RiskLevel(other).rank


_ORDER = tuple(RiskLevel)
# Lower bound of each level: SAFE 0-9, LOW 10-29, MEDIUM 30-59, HIGH 60-84, CRITICAL 85+.
_THRESHOLDS = (
    (85, RiskLevel.CRITICAL),
    (60, RiskLevel.HIGH),
    (30, RiskLevel.MEDIUM),
    (10, RiskLevel.LOW),
)

ENTITY_SEVERITY: dict[str, int] = {
    "CREDIT_CARD": 85, "AADHAAR": 85, "SSN": 85, "IBAN": 80, "PAN": 70, "UPI_ID": 55,
    "IFSC": 25, "PHONE_NUMBER": 40, "EMAIL": 40, "DATE_OF_BIRTH": 45, "PERSON": 35,
    "MEDICAL_RECORD_NUMBER": 75, "ICD10_CODE": 50, "MEDICATION": 20, "CONDITION": 20,
    "HIGH_ENTROPY_STRING": 60, "SECRET_ASSIGNMENT": 90,
}  # fmt: skip
CATEGORY_SEVERITY: dict[Category, int] = {
    Category.PII: 40,
    Category.PHI: 50,
    Category.FINANCIAL: 60,
    Category.SECRET: 95,
}
# Identifiers that turn a medical term into PHI about a specific person.
_IDENTIFIERS = frozenset(
    {
        "PERSON",
        "DATE_OF_BIRTH",
        "MEDICAL_RECORD_NUMBER",
        "AADHAAR",
        "SSN",
        "EMAIL",
        "PHONE_NUMBER",
        "PAN",
    }
)
_LINKED_PHI_SCORE = 85
_BREADTH_STEP, _BREADTH_CAP = 5, 15


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    score: int  # 0-100
    level: RiskLevel
    data_score: int
    injection_score: float  # 0.0-1.0


def level_for(value: int) -> RiskLevel:
    for lower_bound, level in _THRESHOLDS:
        if value >= lower_bound:
            return level
    return RiskLevel.SAFE


def _severity(d: Detection) -> int:
    return ENTITY_SEVERITY.get(d.entity_type, CATEGORY_SEVERITY.get(d.category, 40))


def score(detections: Iterable[Detection]) -> RiskAssessment:
    dets = list(detections)
    data = [d for d in dets if d.category is not Category.INJECTION]

    data_score = max((_severity(d) * d.confidence for d in data), default=0.0)
    entity_types = {d.entity_type for d in data}
    if any(d.category is Category.PHI for d in data) and entity_types & _IDENTIFIERS:
        data_score = max(data_score, _LINKED_PHI_SCORE)
    if entity_types:
        data_score += min(_BREADTH_STEP * (len(entity_types) - 1), _BREADTH_CAP)

    inj = injection_score(dets)
    total = min(100, round(max(data_score, inj * 100)))
    return RiskAssessment(
        score=total,
        level=level_for(total),
        data_score=min(100, round(data_score)),
        injection_score=inj,
    )
