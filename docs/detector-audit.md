# Detector audit (before the v3 restructure)

This is a short audit of every detection stage at commit 81605f4 (v2.0.0). For each it
lists what it detects, its known limits and its tests. It was written before the
restructure so that the restructure provably changes nothing. Behaviour is pinned by
`spec/vectors/golden-v1.json`, and the accuracy figures in `eval/RESULTS.md` (holdout v1)
are unchanged.

Test counts are the collected pytest cases, including parametrized cases.

| Stage | Detects | Known limits | Tests |
|---|---|---|---|
| **normalize** (`engine/normalize.py`) | Removes zero-width, invisible and control characters. Folds NFKC, full-width forms, maths letters, Cyrillic/Greek homoglyphs, diacritics on Latin letters, and Unicode digits. Maps every span back to the original text. | Homoglyph table covers Cyrillic and Greek only. Normalisation follows the Unicode version of the Python runtime. | 14 |
| **checksum** (`detectors/checksum.py`) | Luhn (cards), Verhoeff (Aadhaar), ISO 13616 mod-97 (IBAN). | Validates only; the patterns decide what reaches it. | 30 |
| **regex_pii** (`detectors/regex_pii.py`) | EMAIL, PHONE_NUMBER (Indian, US, international with context), SSN (with context), DATE_OF_BIRTH (with a cue), PERSON (after a title only), AADHAAR (Verhoeff), PAN, CREDIT_CARD (Luhn and issuer prefix), IBAN (mod-97 and country length), IFSC, UPI_ID. | **No detector for addresses, passport numbers or bank account numbers.** PERSON is found only after a title, so free-text names are mostly missed (19% name recall on holdout v1). Spelled-out values ("jane dot doe at example dot com") are missed (`obf-spelled-email`). | 109 |
| **phi** (`detectors/phi.py`) | MEDICAL_RECORD_NUMBER (with a cue), ICD10_CODE (dotted, or undotted after a diagnosis cue), MEDICATION and CONDITION from a short curated list (low confidence alone, escalated next to an identifier). | Not a clinical vocabulary (no RxNorm/SNOMED). Dotted alphanumerics can look like ICD-10: "B12.3" in a product list is redacted (`fp-product-code`, a recorded false positive). | 28 |
| **secrets** (`detectors/secrets.py`) | Google, Anthropic, OpenAI, GitHub, AWS, Slack token and webhook, JWT, PRIVATE_KEY blocks, `password=` style SECRET_ASSIGNMENT, credentials in URLs, HIGH_ENTROPY_STRING fallback. | Entropy fallback is conservative by design: hex SHAs and UUIDs are never flagged, so a hex-only secret is missed. Unknown vendor formats rely on the fallback. | 34 → **37** |
| **injection** (`detectors/injection.py`) | INSTRUCTION_OVERRIDE, NEW_INSTRUCTIONS, SYSTEM_PROMPT_EXTRACTION, JAILBREAK, DELIMITER_ATTACK, ENCODED_PAYLOAD, INDIRECT_INSTRUCTION. Handles leetspeak, rot13, spaced letters and base64 (one nested level); patterns in EN, FR, ES, DE, HI, Hinglish. | **Patterns, not semantics: 36% recall on holdout v1.** Paraphrased attacks pass (`inj-paraphrase`), and so does an encoding the decoder doesn't know (`adv-nested-encoding`). Only common phrasings in the listed languages. A payload after 64K characters of one base64 blob is flagged at 0.5, not decoded. | 102 |
| **leakage** (`engine/leakage.py`, outbound) | SYSTEM_PROMPT_LEAK: verbatim reuse of the system prompt, word 8-gram shingles. | Paraphrased or translated leaks are not caught. | 4 |
| **scoring, policy, redactor, pipeline** | Risk score (noisy-OR for injection), policy decisions, tokenisation with a per-request vault, overlap resolution, fail-closed on detector errors. | Not detectors; covered for completeness. | 20 / 23 / 9 / 17 |
| **ner** (`detectors/ner.py`) | A placeholder that refuses to run if enabled. | Off by default; measured separately (eval/RESULTS.md). | via pipeline tests |

## Gaps found and fixed (tests only, no behaviour change)

1. **`SLACK_WEBHOOK` had no test at all**, positive or negative. Added
   `test_slack_webhook_url_is_flagged_whole` and `test_slack_webhook_false_positives`
   (2 cases).
2. **Nothing checked that every emitted entity type is registered.** Policies may only
   name types in `ENTITY_CATEGORIES`, and an unregistered type would make a rule
   impossible to write. Added `test_registry.py`: it runs every detector over the golden
   inputs and asserts each emitted type is registered under the category the detector
   gives it.

These new tests pass against the existing code: they record current behaviour, they
don't change it.

## Gaps found and left as they are (behaviour, not tests)

Recorded here and in the golden snapshot. They are **not** fixed in Phase 0, because
the restructure must not change behaviour:

- no address, passport or bank-account detection;
- PERSON only after titles;
- spelled-out PII;
- paraphrased injection;
- `fp-product-code`.

Fixes belong after holdout v2 exists, so their effect can be measured.
