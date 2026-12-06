import pytest

from sentinel_core.detectors.base import Category, Detection
from sentinel_core.engine.scoring import RiskLevel, level_for, score


def det(cat: Category, entity: str, conf: float = 0.95) -> Detection:
    return Detection(cat, entity, 0, 4, conf, "test")


def test_no_detections_is_safe() -> None:
    risk = score([])
    assert (risk.score, risk.level) == (0, RiskLevel.SAFE)


@pytest.mark.parametrize(
    ("value", "level"),
    [(0, "SAFE"), (9, "SAFE"), (10, "LOW"), (29, "LOW"), (30, "MEDIUM"), (59, "MEDIUM"),
     (60, "HIGH"), (84, "HIGH"), (85, "CRITICAL"), (100, "CRITICAL")],
)  # fmt: skip
def test_level_boundaries(value: int, level: str) -> None:
    assert level_for(value) == RiskLevel(level)


def test_levels_are_ordered() -> None:
    assert RiskLevel.SAFE < RiskLevel.LOW < RiskLevel.MEDIUM < RiskLevel.HIGH < RiskLevel.CRITICAL


def test_secret_is_critical() -> None:
    assert score([det(Category.SECRET, "GOOGLE_API_KEY")]).level == RiskLevel.CRITICAL


def test_card_is_high() -> None:
    assert score([det(Category.FINANCIAL, "CREDIT_CARD")]).level == RiskLevel.HIGH


def test_email_alone_is_medium() -> None:
    assert score([det(Category.PII, "EMAIL")]).level == RiskLevel.MEDIUM


def test_bare_medical_term_is_low() -> None:
    assert score([det(Category.PHI, "CONDITION", 0.5)]).level == RiskLevel.LOW


def test_medical_term_linked_to_a_person_escalates() -> None:
    alone = score([det(Category.PHI, "CONDITION", 0.7)])
    linked = score([det(Category.PHI, "CONDITION", 0.7), det(Category.PII, "PERSON", 0.7)])

    assert linked.score > alone.score
    assert linked.level >= RiskLevel.CRITICAL


def test_more_distinct_entities_raise_the_score_with_a_cap() -> None:
    one = score([det(Category.PII, "EMAIL")])
    three = score(
        [det(Category.PII, "EMAIL"), det(Category.PII, "PHONE_NUMBER"), det(Category.PII, "PERSON")]
    )

    assert one.score < three.score <= one.score + 15


def test_injection_uses_its_own_score() -> None:
    risk = score([det(Category.INJECTION, "INSTRUCTION_OVERRIDE", 0.9)])
    assert risk.injection_score == 0.9
    assert risk.score == 90
    assert risk.level == RiskLevel.CRITICAL


def test_score_is_clamped() -> None:
    many = [det(Category.SECRET, f"S{i}", 1.0) for i in range(10)]
    assert score(many).score == 100
