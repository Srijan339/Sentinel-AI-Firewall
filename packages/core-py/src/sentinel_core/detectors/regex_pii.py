"""Deterministic PII and financial-identifier detection: regex + checksum + context.

Runs on normalized text (see engine.normalize). Design rules:
- A pattern alone is not enough when a checksum exists: cards need Luhn plus a real
  issuer prefix, Aadhaar needs Verhoeff, IBAN needs mod-97 and the country length.
- Ambiguous number shapes (bare 10-digit phones, bare 9-digit SSNs, dates) need
  context words. Phone-shaped numbers after "order", "invoice", "txn"... are kept
  at low confidence (below the default threshold) so the policy decides.
- Digit-run patterns are anchored so they never match inside a longer number.
"""

import re
from collections.abc import Callable, Iterator
from datetime import date

from sentinel_core.detectors.base import Category, Detection
from sentinel_core.detectors.checksum import IBAN_LENGTHS, iban_valid, luhn_valid, verhoeff_valid

NAME = "regex_pii"
_CONTEXT_WINDOW = 30


def _before(text: str, start: int) -> str:
    return text[max(0, start - _CONTEXT_WINDOW) : start].lower()


def _digits(s: str) -> str:
    return "".join(c for c in s if c.isdigit())


def _hit(category: Category, entity: str, start: int, end: int, conf: float) -> Detection:
    return Detection(category, entity, start, end, conf, NAME)


# ---- Credit cards ----------------------------------------------------------------

_CARD_RE = re.compile(r"(?<![\d])\d(?:[ -]?\d){12,18}(?![\d])")
# Visa, Mastercard (51-55, 2221-2720), Amex, Diners/JCB, Discover/RuPay/Maestro/UnionPay.
_CARD_PREFIX_RE = re.compile(r"^(?:4|5[0-8]|2[2-7]|3[0-9]|6|8[12])")


def _cards(text: str) -> Iterator[Detection]:
    for m in _CARD_RE.finditer(text):
        num = _digits(m.group())
        if _CARD_PREFIX_RE.match(num) and luhn_valid(num):
            yield _hit(Category.FINANCIAL, "CREDIT_CARD", m.start(), m.end(), 0.95)


# ---- Aadhaar ---------------------------------------------------------------------

_AADHAAR_RE = re.compile(r"(?<![\d])[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?![\d])")


def _aadhaar(text: str) -> Iterator[Detection]:
    for m in _AADHAAR_RE.finditer(text):
        if verhoeff_valid(_digits(m.group())):
            yield _hit(Category.PII, "AADHAAR", m.start(), m.end(), 0.9)


# ---- PAN, IFSC, UPI ------------------------------------------------------------------

# 4th letter is the holder type: Person, Company, HUF, Firm, AOP, Trust, BOI, Local
# authority, artificial Juridical person, Government.
_PAN_RE = re.compile(r"(?<![A-Za-z0-9])[A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z](?![A-Za-z0-9])", re.I)
_IFSC_RE = re.compile(r"(?<![A-Za-z0-9])[A-Z]{4}0[A-Z0-9]{6}(?![A-Za-z0-9])", re.I)
# Only well-known PSP handles, so "user@company" or "meet me @home" never match.
_UPI_HANDLES = (
    "okaxis|okhdfcbank|okicici|oksbi|ybl|ibl|axl|paytm|ptyes|ptaxis|pthdfc|ptsbi|upi|apl|"
    "yapl|rapl|ratn|icici|sbi|hdfcbank|axisbank|kotak|indus|federal|barodampay|aubank|"
    "idfcbank|pnb|boi|cnrb|unionbank|fbl|jupiteraxis|fam|freecharge|airtel|jio|waaxis|"
    "wahdfcbank|wasbi|waicici|abfspay|ikwik|timecosmos|axisb|yesbank|postbank|dbs"
)
_UPI_RE = re.compile(
    rf"(?<![\w.+-])[A-Za-z0-9][\w.-]{{1,255}}@(?:{_UPI_HANDLES})(?!\.?[A-Za-z0-9])", re.I
)


def _pan_ifsc_upi(text: str) -> Iterator[Detection]:
    for m in _PAN_RE.finditer(text):
        yield _hit(Category.PII, "PAN", m.start(), m.end(), 0.9)
    for m in _IFSC_RE.finditer(text):
        yield _hit(Category.FINANCIAL, "IFSC", m.start(), m.end(), 0.8)
    for m in _UPI_RE.finditer(text):
        yield _hit(Category.FINANCIAL, "UPI_ID", m.start(), m.end(), 0.9)


# ---- Phones ------------------------------------------------------------------------

_PHONE_POSITIVE = re.compile(
    r"\b(?:call|phone|ph|mobile|mob|cell|tel|telephone|whatsapp|contact|sms|text|reach|dial)\b"
)
_PHONE_NEGATIVE = re.compile(
    r"\b(?:order|invoice|inv|txn|transaction|ref|reference|tracking|awb|ticket|sku|po|id|"
    r"account|acct|a/c|policy|case|booking|pnr|serial|version|isbn|batch|lot)\b"
)
_IN_PHONE_RE = re.compile(
    r"(?<![\d+])(?P<prefix>(?:\+|00)91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}(?![\d])"
)
_US_PHONE_RE = re.compile(
    r"(?<![\d+])(?:"
    # With +1 or a parenthesised area code the shape is evidence enough, so the exchange
    # is not checked (people write fictional numbers such as "(555) 010-4477").
    r"(?P<prefix>\+1[\s.-]?)(?:\([2-9]\d{2}\)[\s.-]?|[2-9]\d{2}[\s.-])\d{3}[\s.-]\d{4}"
    r"|\([2-9]\d{2}\)[\s.-]?\d{3}[\s.-]\d{4}"
    # Bare dashed digits could be any id: require a valid exchange (2-9).
    r"|[2-9]\d{2}[\s.-][2-9]\d{2}[\s.-]\d{4}"
    r"|(?P<prefix2>\+1)[2-9]\d{2}[2-9]\d{6}"
    r")(?![\d])"
)
# Other countries, written with a "+" country code: "+44 20 7123 4567", "+33 1 42 68 53 00".
# +1 and +91 are left to the patterns above. E.164 allows at most 15 digits.
_INTL_PHONE_RE = re.compile(
    r"(?<![\w+])\+(?!91)[2-9]\d{0,2}[\s.-]?(?:\(\d{1,4}\)|\d{1,4})(?:[\s.-]?\d{2,4}){1,4}(?![\d])"
)
_INTL_MIN_DIGITS, _INTL_MAX_DIGITS = 9, 15


# A negative context word ("order", "invoice"...) lowers confidence instead of hiding
# the match: otherwise typing "invoice" before a phone number would evade detection.
# Both values sit below the default policy threshold (0.6); the policy decides.
_NEGATIVE_CONTEXT_CONF = 0.4
_NEGATIVE_CONTEXT_GROUPED_CONF = 0.5  # phone-style grouping ("98765 43210") is more evidence


def _phone_confidence(text: str, m: re.Match[str], has_prefix: bool, base: float) -> float:
    if has_prefix:
        return 0.9
    ctx = _before(text, m.start())
    if _PHONE_POSITIVE.search(ctx):
        return 0.85
    if _PHONE_NEGATIVE.search(ctx):
        grouped = any(not c.isdigit() for c in m.group())
        return _NEGATIVE_CONTEXT_GROUPED_CONF if grouped else _NEGATIVE_CONTEXT_CONF
    return base


def _phones(text: str) -> Iterator[Detection]:
    for m in _IN_PHONE_RE.finditer(text):
        conf = _phone_confidence(text, m, m.group("prefix") is not None, 0.6)
        yield _hit(Category.PII, "PHONE_NUMBER", m.start(), m.end(), conf)
    for m in _US_PHONE_RE.finditer(text):
        has_prefix = m.group("prefix") is not None or m.group("prefix2") is not None
        # US numbers always carry separators or +1, so the shape alone is evidence.
        conf = _phone_confidence(text, m, has_prefix, 0.75)
        yield _hit(Category.PII, "PHONE_NUMBER", m.start(), m.end(), conf)
    for m in _INTL_PHONE_RE.finditer(text):
        digits = sum(c.isdigit() for c in m.group())
        if _INTL_MIN_DIGITS <= digits <= _INTL_MAX_DIGITS:
            yield _hit(Category.PII, "PHONE_NUMBER", m.start(), m.end(), 0.85)


# ---- Email -------------------------------------------------------------------------

_EMAIL_RE = re.compile(
    r"(?<![\w.+-])[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@[A-Za-z0-9-]{1,63}"
    r"(?:\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,24}(?![\w-])"
)


def _in_url_authority(text: str, start: int) -> bool:
    """True for the user:password@ part of a URL ("https://user@host"): not an email."""
    window = text[max(0, start - 300) : start]
    token = window.rsplit(None, 1)[-1] if window.strip() else ""
    return "://" in token


def _emails(text: str) -> Iterator[Detection]:
    for m in _EMAIL_RE.finditer(text):
        if _in_url_authority(text, m.start()):
            continue  # credentials in a URL are reported by the secrets detector
        yield _hit(Category.PII, "EMAIL", m.start(), m.end(), 0.95)


# ---- SSN ---------------------------------------------------------------------------

# Never issued: area 000, 666, 900-999; group 00; serial 0000.
_SSN_SEP_RE = re.compile(
    r"(?<![\d-])(?!000|666|9\d\d)\d{3}(?P<s>[- ])(?!00)\d{2}(?P=s)(?!0000)\d{4}(?![\d-])"
)
_SSN_BARE_RE = re.compile(r"(?<![\d])(?!000|666|9\d\d)\d{3}(?!00)\d{2}(?!0000)\d{4}(?![\d])")
_SSN_CONTEXT = re.compile(r"\b(?:ssn|social\s+security(?:\s+(?:number|no))?|ss#)")


def _ssn(text: str) -> Iterator[Detection]:
    for m in _SSN_SEP_RE.finditer(text):
        conf = 0.95 if _SSN_CONTEXT.search(_before(text, m.start())) else 0.85
        yield _hit(Category.PII, "SSN", m.start(), m.end(), conf)
    for m in _SSN_BARE_RE.finditer(text):
        if _SSN_CONTEXT.search(_before(text, m.start())):
            yield _hit(Category.PII, "SSN", m.start(), m.end(), 0.85)


# ---- IBAN --------------------------------------------------------------------------

_IBAN_START_RE = re.compile(r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?=[ ]?[A-Z0-9])", re.I)


def _iban(text: str) -> Iterator[Detection]:
    for m in _IBAN_START_RE.finditer(text):
        expected = IBAN_LENGTHS.get(m.group()[:2].upper())
        if expected is None:
            continue
        # Walk forward collecting exactly `expected` alphanumerics (single spaces allowed).
        count, i = 0, m.start()
        while i < len(text) and count < expected:
            ch = text[i]
            if ch.isascii() and ch.isalnum():
                count += 1
            elif not (ch == " " and i + 1 < len(text) and text[i + 1] != " "):
                break
            i += 1
        if count != expected or (i < len(text) and text[i].isalnum()):
            continue
        if iban_valid(text[m.start() : i]):
            yield _hit(Category.FINANCIAL, "IBAN", m.start(), i, 0.95)


# ---- Date of birth (context required) ------------------------------------------------

_MONTHS = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}  # fmt: skip
_MONTH = (
    r"(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|"
    r"sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)"
)
_DOB_RE = re.compile(
    r"(?<![a-z])(?:d\.?\s?o\.?\s?b\.?|date\s+of\s+birth|birth\s?date|born(?:\s+on)?|birthday)"
    r"(?:\s*[:\-]?\s*|\s+is\s+)"
    r"(?P<date>"
    r"(?P<a>\d{1,2})[/.-](?P<b>\d{1,2})[/.-](?P<y1>\d{4})"
    r"|(?P<y2>\d{4})-(?P<m2>\d{1,2})-(?P<d2>\d{1,2})"
    rf"|(?P<d3>\d{{1,2}})(?:st|nd|rd|th)?\s+(?P<mon3>{_MONTH}),?\s+(?P<y3>\d{{4}})"
    rf"|(?P<mon4>{_MONTH})\s+(?P<d4>\d{{1,2}})(?:st|nd|rd|th)?,?\s+(?P<y4>\d{{4}})"
    r")(?![\d])",
    re.I,
)


def _valid_birth_date(y: int, m: int, d: int) -> bool:
    if not 1900 <= y <= date.today().year:
        return False
    try:
        return date(y, m, d) <= date.today()
    except ValueError:
        return False


def _dob_is_valid(m: re.Match[str]) -> bool:
    g = m.group
    if g("y1"):
        a, b, y = int(g("a")), int(g("b")), int(g("y1"))
        return _valid_birth_date(y, b, a) or _valid_birth_date(y, a, b)  # dd/mm or mm/dd
    if g("y2"):
        return _valid_birth_date(int(g("y2")), int(g("m2")), int(g("d2")))
    if g("y3"):
        return _valid_birth_date(int(g("y3")), _MONTHS[g("mon3")[:3].lower()], int(g("d3")))
    return _valid_birth_date(int(g("y4")), _MONTHS[g("mon4")[:3].lower()], int(g("d4")))


def _dob(text: str) -> Iterator[Detection]:
    for m in _DOB_RE.finditer(text):
        if _dob_is_valid(m):
            yield _hit(Category.PII, "DATE_OF_BIRTH", m.start("date"), m.end("date"), 0.9)


# ---- Person names after a cue word ----------------------------------------------------
# A cheap stand-in for NER: only capitalized names right after a cue such as "patient",
# "Mr." or "my name is". Bare names without a cue are NOT found (documented limitation).

_PERSON_RE = re.compile(
    r"(?<![A-Za-z])(?i:patient|client|customer|employee|applicant|member|beneficiary|"
    r"mr|mrs|ms|miss|dr|prof|my\s+name\s+is|name\s+is|name:|named)\.?\s+"
    r"(?P<name>[A-Z][a-z]+(?:[ '-][A-Z][a-z]+){0,2})(?![A-Za-z])"
)
_NOT_NAMES = frozenset(
    [
        "This",
        "That",
        "These",
        "Those",
        "The",
        "A",
        "An",
        "It",
        "Is",
        "Was",
        "Will",
        "Has",
        "Had",
        "Today",
        "Tomorrow",
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
        "Sunday",
        "Portal",
        "Services",
        "Service",
        "Team",
        "Support",
        "Data",
        "Record",
        "Records",
        "Account",
        "Id",
    ]
)


def _persons(text: str) -> Iterator[Detection]:
    for m in _PERSON_RE.finditer(text):
        if m.group("name").split()[0] not in _NOT_NAMES:
            yield _hit(Category.PII, "PERSON", m.start("name"), m.end("name"), 0.7)


# ---- Detector -------------------------------------------------------------------------

_RULES: tuple[Callable[[str], Iterator[Detection]], ...] = (
    _cards,
    _aadhaar,
    _pan_ifsc_upi,
    _phones,
    _emails,
    _ssn,
    _iban,
    _dob,
    _persons,
)


class PiiDetector:
    name = NAME

    def detect(self, text: str) -> list[Detection]:
        return [hit for rule in _RULES for hit in rule(text)]
