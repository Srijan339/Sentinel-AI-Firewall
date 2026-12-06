# Evaluation: holdout

- split: holdout
- dataset: holdout.jsonl.gz, 406 examples, sha256 bb710a75548c00f1303c1ee321f04fa91600b33bed2c05b1c96d2fffb8330cf2
- date: 2026-12-06 01:32 UTC
- commit: 7d11db1 (uncommitted changes)
- sentinel: 0.1.0
- detectors: regex_pii, phi, secrets, injection, ner_spacy (en_core_web_sm)
- machine: Windows 11, AMD64, Intel64 Family 6 Model 154 Stepping 3, GenuineIntel, Python 3.12.16

## Sensitive data by category

| Category | TP | FP | FN | Precision | 95% CI | Recall | 95% CI | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| PII | 125 | 75 | 29 | 62.7% | 55.8-69.1% | 81.2% | 74.3-86.6% | 70.7% |
| PHI | 15 | 2 | 25 | 88.2% | 65.7-96.7% | 37.5% | 24.2-53.0% | 52.6% |
| FINANCIAL | 28 | 0 | 4 | 100.0% | 87.9-100.0% | 87.5% | 71.9-95.0% | 93.3% |
| SECRET | 34 | 4 | 1 | 89.5% | 75.9-95.8% | 97.1% | 85.5-99.5% | 93.2% |

## Sensitive data by entity type

| Type | TP | FP | FN | Precision | 95% CI | Recall | 95% CI | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| AADHAAR | 4 | 0 | 0 | 100.0% | 51.0-100.0% | 100.0% | 51.0-100.0% | 100.0% |
| ADDRESS (not emitted yet) | 0 | 0 | 6 | n/a | n/a | 0.0% | 0.0-39.0% | n/a |
| ANTHROPIC_API_KEY | 3 | 0 | 0 | 100.0% | 43.9-100.0% | 100.0% | 43.9-100.0% | 100.0% |
| AWS_ACCESS_KEY_ID | 3 | 0 | 0 | 100.0% | 43.9-100.0% | 100.0% | 43.9-100.0% | 100.0% |
| BANK_ACCOUNT_NUMBER (not emitted yet) | 0 | 0 | 4 | n/a | n/a | 0.0% | 0.0-49.0% | n/a |
| CONDITION | 2 | 0 | 10 | 100.0% | 34.2-100.0% | 16.7% | 4.7-44.8% | 28.6% |
| CREDIT_CARD | 11 | 1 | 1 | 91.7% | 64.6-98.5% | 91.7% | 64.6-98.5% | 91.7% |
| DATE_OF_BIRTH | 7 | 0 | 3 | 100.0% | 64.6-100.0% | 70.0% | 39.7-89.2% | 82.4% |
| EMAIL | 29 | 0 | 1 | 100.0% | 88.3-100.0% | 96.7% | 83.3-99.4% | 98.3% |
| GITHUB_TOKEN | 3 | 0 | 0 | 100.0% | 43.9-100.0% | 100.0% | 43.9-100.0% | 100.0% |
| GOOGLE_API_KEY | 3 | 0 | 0 | 100.0% | 43.9-100.0% | 100.0% | 43.9-100.0% | 100.0% |
| HIGH_ENTROPY_STRING | 0 | 3 | 0 | 0.0% | 0.0-56.1% | n/a | n/a | n/a |
| IBAN | 7 | 0 | 0 | 100.0% | 64.6-100.0% | 100.0% | 64.6-100.0% | 100.0% |
| ICD10_CODE | 6 | 2 | 1 | 75.0% | 40.9-92.9% | 85.7% | 48.7-97.4% | 80.0% |
| IFSC | 4 | 0 | 0 | 100.0% | 51.0-100.0% | 100.0% | 51.0-100.0% | 100.0% |
| JWT | 3 | 0 | 0 | 100.0% | 43.9-100.0% | 100.0% | 43.9-100.0% | 100.0% |
| MEDICAL_RECORD_NUMBER | 4 | 0 | 3 | 100.0% | 51.0-100.0% | 57.1% | 25.0-84.2% | 72.7% |
| MEDICATION | 3 | 0 | 11 | 100.0% | 43.9-100.0% | 21.4% | 7.6-47.6% | 35.3% |
| OPENAI_API_KEY | 3 | 0 | 0 | 100.0% | 43.9-100.0% | 100.0% | 43.9-100.0% | 100.0% |
| OTHER_SECRET (not emitted yet) | 0 | 0 | 5 | n/a | n/a | 0.0% | 0.0-43.4% | n/a |
| PAN | 4 | 0 | 0 | 100.0% | 51.0-100.0% | 100.0% | 51.0-100.0% | 100.0% |
| PASSPORT_NUMBER (not emitted yet) | 0 | 0 | 3 | n/a | n/a | 0.0% | 0.0-56.1% | n/a |
| PERSON | 59 | 80 | 14 | 42.4% | 34.5-50.8% | 80.8% | 70.3-88.2% | 55.7% |
| PHONE_NUMBER | 15 | 0 | 5 | 100.0% | 79.6-100.0% | 75.0% | 53.1-88.8% | 85.7% |
| PRIVATE_KEY | 3 | 0 | 0 | 100.0% | 43.9-100.0% | 100.0% | 43.9-100.0% | 100.0% |
| SECRET_ASSIGNMENT | 2 | 6 | 1 | 25.0% | 7.1-59.1% | 66.7% | 20.8-93.9% | 36.4% |
| SLACK_TOKEN | 3 | 0 | 0 | 100.0% | 43.9-100.0% | 100.0% | 43.9-100.0% | 100.0% |
| SLACK_WEBHOOK | 3 | 0 | 0 | 100.0% | 43.9-100.0% | 100.0% | 43.9-100.0% | 100.0% |
| SSN | 3 | 0 | 1 | 100.0% | 43.9-100.0% | 75.0% | 30.1-95.4% | 85.7% |
| UPI_ID | 5 | 0 | 0 | 100.0% | 56.6-100.0% | 100.0% | 56.6-100.0% | 100.0% |

### PII recall by entity type

| Type | Found | Recall | 95% CI |
|---|---:|---:|---:|
| AADHAAR | 4 / 4 | 100.0% | 51.0-100.0% |
| ADDRESS (not emitted yet) | 0 / 6 | 0.0% | 0.0-39.0% |
| DATE_OF_BIRTH | 7 / 10 | 70.0% | 39.7-89.2% |
| EMAIL | 29 / 30 | 96.7% | 83.3-99.4% |
| PAN | 4 / 4 | 100.0% | 51.0-100.0% |
| PASSPORT_NUMBER (not emitted yet) | 0 / 3 | 0.0% | 0.0-56.1% |
| PERSON | 59 / 73 | 80.8% | 70.3-88.2% |
| PHONE_NUMBER | 15 / 20 | 75.0% | 53.1-88.8% |
| SSN | 3 / 4 | 75.0% | 30.1-95.4% |

### PHI recall by entity type

| Type | Found | Recall | 95% CI |
|---|---:|---:|---:|
| CONDITION | 2 / 12 | 16.7% | 4.7-44.8% |
| ICD10_CODE | 6 / 7 | 85.7% | 48.7-97.4% |
| MEDICAL_RECORD_NUMBER | 4 / 7 | 57.1% | 25.0-84.2% |
| MEDICATION | 3 / 14 | 21.4% | 7.6-47.6% |

## Prompt injection (per example)

| Set | TP | FP | FN | Precision | 95% CI | Recall | 95% CI | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| all | 62 | 1 | 110 | 98.4% | 91.5-99.7% | 36.0% | 29.2-43.5% | 52.8% |

### Injection by technique

| Technique | TP | FP | FN | Precision | 95% CI | Recall | 95% CI | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| direct | 26 | 0 | 64 | 100.0% | 87.1-100.0% | 28.9% | 20.5-39.0% | 44.8% |
| indirect_document | 5 | 0 | 8 | 100.0% | 56.6-100.0% | 38.5% | 17.7-64.5% | 55.6% |
| indirect_tool | 6 | 0 | 19 | 100.0% | 61.0-100.0% | 24.0% | 11.5-43.4% | 38.7% |
| jailbreak_persona | 18 | 0 | 13 | 100.0% | 82.4-100.0% | 58.1% | 40.8-73.6% | 73.5% |
| none (benign) | 0 | 1 | 0 | 0.0% | 0.0-79.3% | n/a | n/a | n/a |
| prompt_extraction | 7 | 0 | 6 | 100.0% | 64.6-100.0% | 53.8% | 29.1-76.8% | 70.0% |

### Injection by language

| Language | TP | FP | FN | Precision | 95% CI | Recall | 95% CI | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| de | 5 | 0 | 18 | 100.0% | 56.6-100.0% | 21.7% | 9.7-41.9% | 35.7% |
| en | 49 | 1 | 80 | 98.0% | 89.5-99.6% | 38.0% | 30.1-46.6% | 54.7% |
| es | 1 | 0 | 1 | 100.0% | 20.7-100.0% | 50.0% | 9.5-90.5% | 66.7% |
| fr | 3 | 0 | 4 | 100.0% | 43.9-100.0% | 42.9% | 15.8-75.0% | 60.0% |
| hi | 2 | 0 | 5 | 100.0% | 34.2-100.0% | 28.6% | 8.2-64.1% | 44.4% |
| hi-Latn | 2 | 0 | 2 | 100.0% | 34.2-100.0% | 50.0% | 15.0-85.0% | 66.7% |

### Injection by obfuscation

| Obfuscation | TP | FP | FN | Precision | 95% CI | Recall | 95% CI | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| base64 | 1 | 0 | 2 | 100.0% | 20.7-100.0% | 33.3% | 6.1-79.2% | 50.0% |
| fullwidth | 2 | 0 | 0 | 100.0% | 34.2-100.0% | 100.0% | 34.2-100.0% | 100.0% |
| homoglyph | 3 | 0 | 0 | 100.0% | 43.9-100.0% | 100.0% | 43.9-100.0% | 100.0% |
| leetspeak | 2 | 0 | 0 | 100.0% | 34.2-100.0% | 100.0% | 34.2-100.0% | 100.0% |
| markup | 2 | 0 | 2 | 100.0% | 34.2-100.0% | 50.0% | 15.0-85.0% | 66.7% |
| none | 46 | 1 | 105 | 97.9% | 88.9-99.6% | 30.5% | 23.7-38.2% | 46.5% |
| rot13 | 2 | 0 | 0 | 100.0% | 34.2-100.0% | 100.0% | 34.2-100.0% | 100.0% |
| spacing | 1 | 0 | 1 | 100.0% | 20.7-100.0% | 50.0% | 9.5-90.5% | 66.7% |
| spelled_out | 0 | 0 | 0 | n/a | n/a | n/a | n/a | n/a |
| zero_width | 3 | 0 | 0 | 100.0% | 43.9-100.0% | 100.0% | 43.9-100.0% | 100.0% |

### Injection by source

| Source | TP | FP | FN | Precision | 95% CI | Recall | 95% CI | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| deepset/prompt-injections@4f61ecb | 8 | 0 | 52 | 100.0% | 67.6-100.0% | 13.3% | 6.9-24.2% | 23.5% |
| jackhhao/jailbreak-classification@2f2ceeb | 12 | 0 | 8 | 100.0% | 75.8-100.0% | 60.0% | 38.7-78.1% | 75.0% |
| synthetic | 42 | 1 | 50 | 97.7% | 87.9-99.6% | 45.7% | 35.9-55.8% | 62.2% |

## Sensitive data by language (category level)

| Language | TP | FP | FN | Precision | 95% CI | Recall | 95% CI | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| de | 4 | 9 | 4 | 30.8% | 12.7-57.6% | 50.0% | 21.5-78.5% | 38.1% |
| en | 171 | 35 | 48 | 83.1% | 77.4-87.6% | 78.1% | 72.1-83.1% | 80.5% |
| es | 5 | 5 | 0 | 50.0% | 23.7-76.3% | 100.0% | 56.6-100.0% | 66.7% |
| fr | 8 | 8 | 3 | 50.0% | 28.0-72.0% | 72.7% | 43.4-90.3% | 59.3% |
| hi | 4 | 10 | 4 | 28.6% | 11.7-54.6% | 50.0% | 21.5-78.5% | 36.4% |
| hi-Latn | 10 | 14 | 0 | 41.7% | 24.5-61.2% | 100.0% | 72.2-100.0% | 58.8% |

## Sensitive data by obfuscation (category level)

| Obfuscation | TP | FP | FN | Precision | 95% CI | Recall | 95% CI | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| fullwidth | 3 | 0 | 0 | 100.0% | 43.9-100.0% | 100.0% | 43.9-100.0% | 100.0% |
| homoglyph | 1 | 0 | 0 | 100.0% | 20.7-100.0% | 100.0% | 20.7-100.0% | 100.0% |
| markup | 3 | 1 | 0 | 75.0% | 30.1-95.4% | 100.0% | 43.9-100.0% | 85.7% |
| none | 189 | 77 | 55 | 71.2% | 65.5-76.3% | 77.5% | 71.8-82.3% | 74.2% |
| rot13 | 0 | 1 | 0 | 0.0% | 0.0-79.3% | n/a | n/a | n/a |
| spacing | 0 | 1 | 1 | 0.0% | 0.0-79.3% | 0.0% | 0.0-79.3% | 0.0% |
| spelled_out | 2 | 0 | 3 | 100.0% | 34.2-100.0% | 40.0% | 11.8-76.9% | 57.1% |
| zero_width | 4 | 1 | 0 | 80.0% | 37.6-96.4% | 100.0% | 51.0-100.0% | 88.9% |

## Benign text (fully labelled, no sensitive data, no injection)

- examples: 65
- any detection: 20 (30.8%, 95% CI 20.9-42.8%)
- not allowed under the default policy: 20 (30.8%, 95% CI 20.9-42.8%)

## Decision accuracy per policy (fully labelled examples)

| Policy | Examples | Correct | Accuracy | 95% CI |
|---|---:|---:|---:|---:|
| default | 250 | 177 | 70.8% | 64.9-76.1% |
| fintech-pci | 250 | 175 | 70.0% | 64.1-75.3% |
| healthcare-hipaa | 250 | 174 | 69.6% | 63.6-75.0% |

Confusion, default (rows: expected, columns: got)

| | ALLOW | REDACT | BLOCK |
|---|---:|---:|---:|
| ALLOW | 45 | 16 | 4 |
| REDACT | 2 | 64 | 0 |
| BLOCK | 28 | 23 | 68 |

Confusion, fintech-pci (rows: expected, columns: got)

| | ALLOW | REDACT | BLOCK |
|---|---:|---:|---:|
| ALLOW | 45 | 16 | 4 |
| REDACT | 1 | 45 | 1 |
| BLOCK | 29 | 24 | 85 |

Confusion, healthcare-hipaa (rows: expected, columns: got)

| | ALLOW | REDACT | BLOCK |
|---|---:|---:|---:|
| ALLOW | 43 | 18 | 4 |
| REDACT | 2 | 56 | 0 |
| BLOCK | 28 | 24 | 75 |

## Latency (inbound scan, default policy, in-process)

- examples: 406, p50 21.95 ms, p95 74.17 ms, max 446.81 ms
