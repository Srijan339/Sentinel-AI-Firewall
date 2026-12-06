from pathlib import Path

import pytest
from sentinel_core.detectors.base import Category, Detection
from sentinel_core.engine.policy import (
    Policy,
    PolicyAction,
    PolicyError,
    decide,
    load_policy,
    parse_policy,
)
from sentinel_core.engine.results import DetectorError, ScanResult
from sentinel_core.engine.scoring import score

POLICY_DIR = Path(__file__).resolve().parents[1] / "policies"

BASE = """
name: test
risk_threshold: LOW
on_detector_error: BLOCK
categories:
  PII: {action: REDACT, min_confidence: 0.6}
  PHI: {action: REDACT, min_confidence: 0.6}
  FINANCIAL: {action: REDACT}
  SECRET: {action: BLOCK}
  INJECTION: {action: BLOCK, min_confidence: 0.5}
"""


def scan_of(*dets: Detection, errors: tuple[DetectorError, ...] = ()) -> ScanResult:
    return ScanResult(
        text="x" * 50, normalized="x" * 50, detections=dets, timings=(), errors=errors
    )


def det(cat: Category, entity: str, conf: float = 0.95, start: int = 0) -> Detection:
    return Detection(cat, entity, start, start + 4, conf, "test")


def run(policy: Policy, *dets: Detection, errors: tuple[DetectorError, ...] = ()) -> PolicyAction:
    s = scan_of(*dets, errors=errors)
    return decide(policy, s, score(s.detections)).action


# ---- Shipped policies --------------------------------------------------------------


@pytest.mark.parametrize("name", ["default", "healthcare-hipaa", "fintech-pci"])
def test_shipped_policies_load(name: str) -> None:
    policy = load_policy(POLICY_DIR / f"{name}.yaml")
    assert policy.name == name
    assert set(policy.categories) == set(Category)


def test_fintech_blocks_cards_and_healthcare_redacts_them() -> None:
    card = det(Category.FINANCIAL, "CREDIT_CARD")
    assert run(load_policy(POLICY_DIR / "fintech-pci.yaml"), card) == PolicyAction.BLOCK
    assert run(load_policy(POLICY_DIR / "healthcare-hipaa.yaml"), card) == PolicyAction.REDACT


# ---- Validation ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("yaml_text", "message"),
    [
        (BASE + "surprise: true\n", "surprise"),  # unknown key
        (BASE.replace("SECRET: {action: BLOCK}", "SECRET: {action: NUKE}"), "action"),
        (BASE.replace("  SECRET: {action: BLOCK}\n", ""), "SECRET"),  # missing category
        (BASE + "entities:\n  NOT_A_THING: {action: BLOCK}\n", "NOT_A_THING"),
        (BASE.replace("min_confidence: 0.5", "min_confidence: 1.5"), "min_confidence"),
        (BASE.replace("INJECTION: {action: BLOCK", "INJECTION: {action: REDACT"), "INJECTION"),
        (BASE.replace("name: test", "name: Bad Name!"), "name"),
        ("- just\n- a list\n", "mapping"),
        ("name: [unclosed", "YAML"),
    ],
)
def test_invalid_policies_are_rejected_with_a_clear_message(yaml_text: str, message: str) -> None:
    with pytest.raises(PolicyError, match=message):
        parse_policy(yaml_text)


def test_yaml_python_tags_are_refused() -> None:
    evil = BASE + "description: !!python/object/apply:os.system ['echo pwned']\n"
    with pytest.raises(PolicyError):
        parse_policy(evil)


def test_missing_file_raises_policy_error(tmp_path: Path) -> None:
    with pytest.raises(PolicyError, match="not found"):
        load_policy(tmp_path / "nope.yaml")


# ---- Decisions ----------------------------------------------------------------------


def test_clean_request_is_allowed() -> None:
    assert run(parse_policy(BASE)) == PolicyAction.ALLOW


def test_pii_is_redacted_and_secret_blocks() -> None:
    p = parse_policy(BASE)
    assert run(p, det(Category.PII, "EMAIL")) == PolicyAction.REDACT
    assert (
        run(p, det(Category.PII, "EMAIL"), det(Category.SECRET, "JWT", start=10))
        == PolicyAction.BLOCK
    )


def test_injection_blocks() -> None:
    assert run(parse_policy(BASE), det(Category.INJECTION, "JAILBREAK", 0.9)) == PolicyAction.BLOCK


def test_low_confidence_hits_are_ignored() -> None:
    assert run(parse_policy(BASE), det(Category.PII, "PHONE_NUMBER", 0.55)) == PolicyAction.ALLOW


def test_entity_override_beats_category_rule() -> None:
    p = parse_policy(BASE + "entities:\n  AADHAAR: {action: BLOCK}\n  EMAIL: {action: ALLOW}\n")
    assert run(p, det(Category.PII, "AADHAAR")) == PolicyAction.BLOCK
    assert run(p, det(Category.PII, "EMAIL")) == PolicyAction.ALLOW


def test_requests_below_risk_threshold_are_allowed() -> None:
    p = parse_policy(BASE.replace("risk_threshold: LOW", "risk_threshold: HIGH"))
    assert run(p, det(Category.PII, "EMAIL")) == PolicyAction.ALLOW  # MEDIUM < HIGH
    assert run(p, det(Category.SECRET, "JWT")) == PolicyAction.BLOCK  # CRITICAL


def test_detector_error_fails_closed_by_default() -> None:
    err = (DetectorError(detector="regex_pii", error="RuntimeError"),)
    decision = decide(parse_policy(BASE), scan_of(errors=err), score([]))

    assert decision.action == PolicyAction.BLOCK
    assert any("regex_pii" in r for r in decision.reasons)


def test_redact_decision_lists_only_spans_to_redact() -> None:
    email = det(Category.PII, "EMAIL")
    weak = det(Category.PII, "PHONE_NUMBER", 0.55, start=10)
    s = scan_of(email, weak)

    decision = decide(parse_policy(BASE), s, score(s.detections))

    assert decision.action == PolicyAction.REDACT
    assert decision.redact == (email,)
