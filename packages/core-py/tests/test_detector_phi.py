import pytest

from sentinel_core.detectors.base import Category, Detection
from sentinel_core.detectors.phi import PhiDetector
from sentinel_core.engine.normalize import normalize

DET = PhiDetector()


def found(text: str) -> list[Detection]:
    return DET.detect(normalize(text).text)


def types(text: str) -> set[str]:
    return {d.entity_type for d in found(text)}


def spans(text: str, entity: str) -> list[str]:
    t = normalize(text).text
    return [t[d.start : d.end] for d in DET.detect(t) if d.entity_type == entity]


def test_detector_contract() -> None:
    hits = found("MRN: 00123456, prescribed metformin")
    assert DET.name == "phi"
    assert hits and all(d.category is Category.PHI and d.detector == "phi" for d in hits)


# ---- Medical record numbers (context required) --------------------------------


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ("MRN: 00123456", "00123456"),
        ("medical record number 4567891", "4567891"),
        ("Patient ID PT-882341", "PT-882341"),
        ("MR# 1234567 admitted", "1234567"),
    ],
)
def test_mrn_true_positives(text: str, value: str) -> None:
    assert spans(text, "MEDICAL_RECORD_NUMBER") == [value]


@pytest.mark.parametrize(
    "text",
    ["order 1234567 shipped", "the MRN field is required", "patient ID card is lost"],
)
def test_mrn_false_positives(text: str) -> None:
    assert "MEDICAL_RECORD_NUMBER" not in types(text)


# ---- ICD-10 -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "code"),
    [
        ("diagnosis E11.9 confirmed", "E11.9"),
        ("ICD-10 code J45.909", "J45.909"),
        ("dx: I10", "I10"),  # no dot: only with diagnosis context
        ("fracture S72.001A", "S72.001A"),
        ("U07.1 positive", "U07.1"),
    ],
)
def test_icd10_true_positives(text: str, code: str) -> None:
    assert spans(text, "ICD10_CODE") == [code]


@pytest.mark.parametrize(
    "text",
    [
        "vitamin B12 levels are fine",  # no dot, no diagnosis context
        "take the A10 road",
        "meet in Room C12",
        "upgrade to Python 3.11",
        "flight AI101 is delayed",
    ],
)
def test_icd10_false_positives(text: str) -> None:
    assert "ICD10_CODE" not in types(text)


# ---- Medications and conditions (curated list) -----------------------------------


@pytest.mark.parametrize(
    ("text", "entity"),
    [
        ("prescribed Metformin 500mg twice daily", "MEDICATION"),
        ("started on atorvastatin", "MEDICATION"),
        ("history of type 2 diabetes", "CONDITION"),
        ("tested HIV positive last year", "CONDITION"),
        ("diagnosed with bipolar disorder", "CONDITION"),
    ],
)
def test_terms_true_positives(text: str, entity: str) -> None:
    assert entity in types(text)


def test_bare_medical_terms_have_low_confidence() -> None:
    # "What is diabetes?" is general knowledge, not PHI by itself. The term is still
    # reported (scoring escalates it only when combined with an identifier).
    hits = [d for d in found("What is diabetes?") if d.entity_type == "CONDITION"]
    assert hits and all(d.confidence <= 0.5 for d in hits)


@pytest.mark.parametrize(
    "text",
    [
        "the metformula spreadsheet",  # substring of a longer word
        "HIVE cluster maintenance",  # substring
        "Ship the asthmatically-named product",
    ],
)
def test_terms_need_whole_words(text: str) -> None:
    assert types(text) == set()


def test_benign_business_text_has_no_phi() -> None:
    assert found("Q3 revenue grew 12%. The Room C12 projector needs a new HDMI cable.") == []
