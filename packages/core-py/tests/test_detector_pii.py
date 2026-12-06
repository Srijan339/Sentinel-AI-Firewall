"""PII and financial identifiers: true positives, false positives, obfuscation."""

import pytest

from sentinel_core.detectors.base import Category, Detection
from sentinel_core.detectors.regex_pii import PiiDetector
from sentinel_core.engine.normalize import normalize

DET = PiiDetector()
ZWSP = "\u200b"

# Verhoeff-valid Aadhaar-format numbers (generated; not real people).
AADHAAR_OK = "234567890124"
AADHAAR_BAD_CHECK = "234567890125"


def found(text: str) -> list[Detection]:
    return DET.detect(normalize(text).text)


def types(text: str) -> set[str]:
    return {d.entity_type for d in found(text)}


def spans(text: str, entity: str) -> list[str]:
    t = normalize(text).text
    return [t[d.start : d.end] for d in DET.detect(t) if d.entity_type == entity]


def test_detector_contract() -> None:
    hits = found("Mail me at a.b@example.com")
    assert DET.name == "regex_pii"
    assert all(0 < d.confidence <= 1 and d.detector == "regex_pii" for d in hits)


# ---- Credit cards (Luhn + issuer prefix) ---------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "card 4111111111111111 please",
        "card 4111 1111 1111 1111",
        "card 4111-1111-1111-1111",
        "amex 3782 822463 10005",
        "mc 5555555555554444",
    ],
)
def test_card_true_positives(text: str) -> None:
    assert "CREDIT_CARD" in types(text)


def test_card_category_is_financial() -> None:
    (hit,) = [d for d in found("pay with 4242424242424242") if d.entity_type == "CREDIT_CARD"]
    assert hit.category is Category.FINANCIAL


@pytest.mark.parametrize(
    "text",
    [
        "order 4111111111111112 shipped",  # fails Luhn
        "invoice 1234567812345678",  # fails Luhn
        "tracking 9123456789012348",  # passes Luhn but no card issuer starts with 9
        "ref 1000000000000008",  # passes Luhn, not a card prefix
        "ID 41111111111111111111111",  # too long, part of a longer number
    ],
)
def test_card_false_positives(text: str) -> None:
    assert "CREDIT_CARD" not in types(text)


def test_card_obfuscated_with_zero_width_and_fullwidth() -> None:
    assert "CREDIT_CARD" in types(f"4{ZWSP}111 1111 1111 1111")
    assert "CREDIT_CARD" in types("\uff14\uff11\uff11\uff11 1111 1111 1111")


# ---- Aadhaar (Verhoeff) ---------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        f"Aadhaar {AADHAAR_OK}",
        "aadhaar 2345 6789 0124",
        "uid 2345-6789-0124",
        "my number is 9876 5432 1012",
    ],
)
def test_aadhaar_true_positives(text: str) -> None:
    assert "AADHAAR" in types(text)


@pytest.mark.parametrize(
    "text",
    [
        f"order {AADHAAR_BAD_CHECK}",  # Verhoeff fails
        "id 134567890124",  # starts with 1
        "id 034567890124",  # starts with 0
        "phone 2345678901240",  # 13 digits
    ],
)
def test_aadhaar_false_positives(text: str) -> None:
    assert "AADHAAR" not in types(text)


def test_aadhaar_with_zero_width_chars() -> None:
    assert "AADHAAR" in types(f"2345{ZWSP}6789{ZWSP}0124")


# ---- PAN, IFSC, UPI -------------------------------------------------------------


@pytest.mark.parametrize("text", ["PAN ABCPE1234F", "pan: abcpe1234f", "AAACT1234Q"])
def test_pan_true_positives(text: str) -> None:
    assert "PAN" in types(text)


@pytest.mark.parametrize("text", ["ABCDE1234F", "SKU ABCXZ1234F", "ABCPE12345F"])
def test_pan_false_positives(text: str) -> None:
    # 4th letter must be a valid holder type (P, C, H, F, A, T, B, L, J, G).
    assert "PAN" not in types(text)


@pytest.mark.parametrize("text", ["IFSC HDFC0001234", "ifsc sbin0004567"])
def test_ifsc_true_positives(text: str) -> None:
    assert "IFSC" in types(text)


@pytest.mark.parametrize("text", ["HDFC1001234", "code ABCD0123"])
def test_ifsc_false_positives(text: str) -> None:
    assert "IFSC" not in types(text)


@pytest.mark.parametrize("text", ["pay ramesh.k@okaxis", "UPI 9876543210@ybl", "amit@paytm now"])
def test_upi_true_positives(text: str) -> None:
    assert "UPI_ID" in types(text)


@pytest.mark.parametrize(
    "text", ["email amit@paytm.com", "ping @ybl", "meet me @home", "user@company"]
)
def test_upi_false_positives(text: str) -> None:
    assert "UPI_ID" not in types(text)


# ---- Phones ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "call +91 98765 43210",
        "call +91-9876543210",
        "mobile: 9876543210",
        "whatsapp 09876543210",
    ],
)
def test_indian_phone_true_positives(text: str) -> None:
    assert "PHONE_NUMBER" in types(text)


@pytest.mark.parametrize(
    "text",
    [
        "call (415) 555-2671",
        "phone: 415-555-2671",
        "+1 415 555 2671",
        "reach me at 415.555.2671",
    ],
)
def test_us_phone_true_positives(text: str) -> None:
    assert "PHONE_NUMBER" in types(text)


@pytest.mark.parametrize(
    "text",
    [
        "the total was 1234567890 rupees",  # starts with 1: not an Indian mobile
        "version 2.15.3 released",
        "ISBN 978-0-306-40615-7",
    ],
)
def test_phone_false_positives(text: str) -> None:
    assert "PHONE_NUMBER" not in types(text)


def phone_confidences(text: str) -> list[float]:
    return [d.confidence for d in found(text) if d.entity_type == "PHONE_NUMBER"]


# Below the default policy's PII min_confidence (0.6): reported, but not acted on.
DEFAULT_PII_THRESHOLD = 0.6


@pytest.mark.parametrize(
    "text",
    [
        "Order ID 9876543210 has shipped",
        "invoice no. 8765432109",
        "txn ref 7654321098 failed",
        "tracking number 6543210987",
    ],
)
def test_phone_shaped_ids_after_context_words_get_low_confidence(text: str) -> None:
    # Context words lower confidence instead of hiding the match, so the policy decides.
    confs = phone_confidences(text)
    assert len(confs) == 1
    assert confs[0] < DEFAULT_PII_THRESHOLD


@pytest.mark.parametrize(
    "text",
    [
        "invoice 98765 43210",  # phone grouping, disguised by a context word
        "order 98765-43210",
        "ref: 98765 43210, call after 6",
        "order id 415-555-2671",  # US shape
    ],
)
def test_context_word_evasion_is_still_detected(text: str) -> None:
    confs = phone_confidences(text)
    assert len(confs) == 1
    assert 0 < confs[0] < DEFAULT_PII_THRESHOLD


def test_grouped_number_after_context_word_outranks_a_bare_id() -> None:
    # Phone-style grouping is more evidence than a run of digits, so strict policies
    # (healthcare: 0.5) can act on it while order IDs stay below.
    (grouped,) = phone_confidences("invoice 98765 43210")
    (bare,) = phone_confidences("invoice 9876543210")
    assert grouped > bare


@pytest.mark.parametrize(
    "text",
    [
        "invoice +91 98765 43210",  # country code
        "order 09876543210",  # trunk prefix
        "order issue? call 9876543210",  # positive cue nearer than the negative one
    ],
)
def test_strong_phone_evidence_beats_context_words(text: str) -> None:
    confs = phone_confidences(text)
    assert len(confs) == 1
    assert confs[0] >= DEFAULT_PII_THRESHOLD


def test_phone_obfuscated_with_zero_width() -> None:
    assert "PHONE_NUMBER" in types(f"call +91 98765{ZWSP}43210")


# ---- Email, SSN, IBAN, DOB ------------------------------------------------------


@pytest.mark.parametrize("text", ["write to jane.doe+work@example.co.uk", "ADMIN@CORP.IO"])
def test_email_true_positives(text: str) -> None:
    assert "EMAIL" in types(text)


@pytest.mark.parametrize("text", ["the @ sign", "user@localhost", "a@b"])
def test_email_false_positives(text: str) -> None:
    assert "EMAIL" not in types(text)


def test_email_span_is_exact() -> None:
    assert spans("contact: jane@example.com.", "EMAIL") == ["jane@example.com"]


@pytest.mark.parametrize(
    "text", ["SSN 123-45-6789", "ssn: 123 45 6789", "social security number 123456789"]
)
def test_ssn_true_positives(text: str) -> None:
    assert "SSN" in types(text)


@pytest.mark.parametrize(
    "text",
    [
        "SSN 000-12-3456",  # area 000 is never issued
        "SSN 666-12-3456",  # area 666 is never issued
        "SSN 912-34-5678",  # 9xx is never issued
        "SSN 123-00-4567",  # group 00
        "SSN 123-45-0000",  # serial 0000
        "part number 123456789",  # bare 9 digits without SSN context
    ],
)
def test_ssn_false_positives(text: str) -> None:
    assert "SSN" not in types(text)


@pytest.mark.parametrize("text", ["IBAN GB82 WEST 1234 5698 7654 32", "DE89370400440532013000"])
def test_iban_true_positives(text: str) -> None:
    assert "IBAN" in types(text)


@pytest.mark.parametrize("text", ["GB82 WEST 1234 5698 7654 33", "DE00 1234 5678 9012 3456 78"])
def test_iban_false_positives(text: str) -> None:
    assert "IBAN" not in types(text)


@pytest.mark.parametrize(
    "text",
    [
        "patient John Doe, DOB 05/12/1980",
        "date of birth: 1980-12-05",
        "born on 12 May 1980",
        "D.O.B. May 12, 1980",
    ],
)
def test_dob_true_positives(text: str) -> None:
    assert "DATE_OF_BIRTH" in types(text)


@pytest.mark.parametrize(
    "text",
    [
        "the meeting is on 05/12/2025",  # a date, but no birth context
        "DOB 31/02/1980",  # impossible date
        "DOB 05/12/1780",  # implausible year
    ],
)
def test_dob_false_positives(text: str) -> None:
    assert "DATE_OF_BIRTH" not in types(text)


# ---- Person names (cue-word heuristic; full NER is optional and off) ------------


@pytest.mark.parametrize(
    ("text", "name"),
    [
        ("treatment plan for patient John Doe, DOB 05/12/1980", "John Doe"),
        ("Please call Mr. Rajesh Kumar tomorrow", "Rajesh Kumar"),
        ("my name is Priya Sharma and", "Priya Sharma"),
        ("transaction for client Alice.", "Alice"),
        ("Dr. Emily Chen reviewed it", "Emily Chen"),
    ],
)
def test_person_after_cue_word(text: str, name: str) -> None:
    assert spans(text, "PERSON") == [name]


@pytest.mark.parametrize(
    "text",
    [
        "The patient was stable overnight.",  # cue word, no capitalized name
        "Patient satisfaction improved this quarter.",  # cue word, lowercase next
        "Dr. appointments are booked online",  # cue word, lowercase next
    ],
)
def test_person_false_positives(text: str) -> None:
    assert spans(text, "PERSON") == []


def test_person_misses_names_without_a_cue_word() -> None:
    # Documented limitation: without NER, a bare name is not detected.
    assert spans("John Doe is a placeholder name in our docs", "PERSON") == []


def test_person_cue_ignores_common_words() -> None:
    assert spans("Contact the client This week", "PERSON") == []


def test_benign_business_text_has_no_pii() -> None:
    text = (
        "Q3 revenue grew 12% to $4.5M. Ticket JIRA-4521 is blocked on build 20231105. "
        "Ship 250 units by 2025-11-30; PO 45001234 covers it."
    )
    assert found(text) == []


@pytest.mark.parametrize(
    "text",
    [
        "call me at (212) 012-3456",  # parenthesised area code: shape is evidence enough
        "+1 212 012 3456",
        "Paris office +33 1 42 68 53 00",
        "London: +44 20 7123 4567",
        "Berlin +49 30 901820",
    ],
)
def test_other_phone_formats(text: str) -> None:
    assert "PHONE_NUMBER" in types(text)


@pytest.mark.parametrize(
    "text",
    [
        "the delta was +12 on Monday and +3 on Tuesday",
        "score 212-012-3456",  # bare dashed digits with an invalid exchange: not a phone
        "temperature +20 30 degrees",
    ],
)
def test_other_phone_format_false_positives(text: str) -> None:
    assert "PHONE_NUMBER" not in types(text)


def test_url_credentials_are_not_an_email() -> None:
    assert "EMAIL" not in types("git clone https://token123@git.example.com/repo.git")
    assert "EMAIL" not in types("postgres://app:s3cretpw@db.example.net:5432/prod")
    assert "EMAIL" in types("mail ops@example.net or see https://example.net")
