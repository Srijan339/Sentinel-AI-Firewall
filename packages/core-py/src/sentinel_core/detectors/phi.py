"""PHI: medical record numbers, ICD-10 codes and a small curated medical vocabulary.

Limitations (by design, documented in the README threat model):
- The medication/condition lists are short and curated, not a clinical vocabulary
  (no RxNorm/SNOMED). Unlisted drugs and conditions are missed.
- A medical term alone is general knowledge, not PHI. Terms are reported with low
  confidence; scoring escalates them only next to a personal identifier.
- Undotted ICD-10 codes ("I10") are only recognised after a diagnosis cue, because
  short letter-digit codes collide with room numbers, roads and vitamins.
"""

import re
from collections.abc import Iterator

from sentinel_core.detectors.base import Category, Detection

NAME = "phi"


def _hit(entity: str, start: int, end: int, conf: float) -> Detection:
    return Detection(Category.PHI, entity, start, end, conf, NAME)


# ---- Medical record numbers (cue required) ---------------------------------------

_MRN_RE = re.compile(
    r"(?<![A-Za-z])(?i:mrn|mr\s?#|medical\s+record\s+(?:number|no\.?|#)|"
    r"patient\s+(?:id|no\.?|number|#)|hospital\s+(?:id|no\.?|number))"
    r"\s*[:#]?\s*(?P<v>[A-Za-z]{0,4}-?\d{5,12})(?![A-Za-z0-9])"
)


def _mrn(text: str) -> Iterator[Detection]:
    for m in _MRN_RE.finditer(text):
        yield _hit("MEDICAL_RECORD_NUMBER", m.start("v"), m.end("v"), 0.9)


# ---- ICD-10 ------------------------------------------------------------------------

_ICD_DOTTED_RE = re.compile(r"(?<![A-Za-z0-9.])[A-Z]\d[0-9A-Z]\.[0-9A-Z]{1,4}(?![A-Za-z0-9.])")
_ICD_CUE_RE = re.compile(
    r"(?<![A-Za-z])(?i:icd(?:-?10)?(?:\s+code)?|diagnosis(?:\s+code)?|dx)\s*[:#]?\s*"
    r"(?P<v>[A-Z]\d[0-9A-Z](?:\.[0-9A-Z]{1,4})?)(?![A-Za-z0-9.])"
)


def _icd10(text: str) -> Iterator[Detection]:
    seen: set[tuple[int, int]] = set()
    for m in _ICD_CUE_RE.finditer(text):
        seen.add((m.start("v"), m.end("v")))
        yield _hit("ICD10_CODE", m.start("v"), m.end("v"), 0.9)
    for m in _ICD_DOTTED_RE.finditer(text):
        if (m.start(), m.end()) not in seen:
            yield _hit("ICD10_CODE", m.start(), m.end(), 0.75)


# ---- Curated medical vocabulary ---------------------------------------------------------

_MEDICATIONS = [
    "metformin",
    "insulin",
    "lisinopril",
    "atorvastatin",
    "rosuvastatin",
    "simvastatin",
    "amlodipine",
    "levothyroxine",
    "omeprazole",
    "pantoprazole",
    "losartan",
    "albuterol",
    "salbutamol",
    "gabapentin",
    "pregabalin",
    "sertraline",
    "fluoxetine",
    "escitalopram",
    "citalopram",
    "bupropion",
    "venlafaxine",
    "prednisone",
    "prednisolone",
    "warfarin",
    "apixaban",
    "rivaroxaban",
    "clopidogrel",
    "methotrexate",
    "adalimumab",
    "infliximab",
    "oxycodone",
    "hydrocodone",
    "tramadol",
    "morphine",
    "fentanyl",
    "buprenorphine",
    "methadone",
    "naloxone",
    "alprazolam",
    "lorazepam",
    "diazepam",
    "clonazepam",
    "quetiapine",
    "risperidone",
    "olanzapine",
    "aripiprazole",
    "lithium",
    "valproate",
    "lamotrigine",
    "levetiracetam",
    "tenofovir",
    "efavirenz",
    "dolutegravir",
    "emtricitabine",
    "semaglutide",
    "liraglutide",
    "empagliflozin",
    "dapagliflozin",
    "sitagliptin",
    "glimepiride",
    "amoxicillin",
    "azithromycin",
    "ciprofloxacin",
    "doxycycline",
    "isoniazid",
    "rifampicin",
    "tamoxifen",
    "letrozole",
    "trastuzumab",
    "pembrolizumab",
    "ozempic",
    "humira",
    "xanax",
    "adderall",
    "methylphenidate",
]
_CONDITIONS = (
    r"diabetes|diabetic|hypertension|hepatitis\s+[abc]|tuberculosis|cancer|carcinoma|"
    r"leukemia|leukaemia|lymphoma|melanoma|schizophrenia|bipolar\s+disorder|"
    r"major\s+depressive\s+disorder|depression|anxiety\s+disorder|epilepsy|asthma|"
    r"alzheimer'?s|dementia|parkinson'?s|multiple\s+sclerosis|chronic\s+kidney\s+disease|"
    r"cirrhosis|syphilis|gonorrh(?:o)?ea|chlamydia|opioid\s+use\s+disorder|"
    r"substance\s+(?:use|abuse)\s+disorder|anorexia(?:\s+nervosa)?|bulimia|autism|"
    r"myocardial\s+infarction|heart\s+failure|stroke|covid-19|hiv\s+positive"
)
# Upper-case only: as ordinary words "aids" or "add" mean something else.
_CONDITIONS_CASED = r"HIV|AIDS|COPD|PTSD|ADHD|HPV"

# Medications are single words: scan whole words once and look them up in a set
# (much faster than a 90-way regex alternation; same whole-word semantics).
_MED_SET = frozenset(m.lower() for m in _MEDICATIONS)
_WORD_RE = re.compile(r"[A-Za-z]+")
_COND_RE = re.compile(rf"(?<![A-Za-z])(?:(?i:{_CONDITIONS})|{_CONDITIONS_CASED})(?![A-Za-z])")
_CLINICAL_CUE = re.compile(
    r"\b(?:prescribed|diagnosed|diagnosis|history\s+of|started\s+on|taking|tested|"
    r"suffers?|treated|treatment|admitted|patient|mg|dose|positive)\b",
    re.I,
)
_TERM_WINDOW = 40


def _term_hit(text: str, entity: str, start: int, end: int) -> Detection:
    window = text[max(0, start - _TERM_WINDOW) : end + _TERM_WINDOW]
    conf = 0.7 if _CLINICAL_CUE.search(window) else 0.5
    return _hit(entity, start, end, conf)


def _terms(text: str) -> Iterator[Detection]:
    for m in _WORD_RE.finditer(text):
        if m.group().lower() in _MED_SET:
            yield _term_hit(text, "MEDICATION", m.start(), m.end())
    for m in _COND_RE.finditer(text):
        yield _term_hit(text, "CONDITION", m.start(), m.end())


class PhiDetector:
    name = NAME

    def detect(self, text: str) -> list[Detection]:
        return [*_mrn(text), *_icd10(text), *_terms(text)]
