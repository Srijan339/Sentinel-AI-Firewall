# Evaluation: holdout

- split: holdout
- dataset: holdout.jsonl.gz, 406 examples, sha256 bb710a75548c00f1303c1ee321f04fa91600b33bed2c05b1c96d2fffb8330cf2
- date: 2026-12-06 01:10 UTC
- commit: 1e80ba4
- sentinel: 0.1.0
- detectors: regex_pii, phi, secrets, injection, ner_spacy (en_core_web_sm)
- machine: Windows 11, AMD64, Intel64 Family 6 Model 154 Stepping 3, GenuineIntel, Python 3.12.16

## Sensitive data by category

| Category | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| PII | 125 | 75 | 29 | 62.7% | 81.2% | 70.7% |
| PHI | 15 | 2 | 25 | 88.2% | 37.5% | 52.6% |
| FINANCIAL | 28 | 0 | 4 | 100.0% | 87.5% | 93.3% |
| SECRET | 34 | 4 | 1 | 89.5% | 97.1% | 93.2% |

## Sensitive data by entity type

| Type | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| AADHAAR | 4 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| ADDRESS (not emitted yet) | 0 | 0 | 6 | n/a | 0.0% | n/a |
| ANTHROPIC_API_KEY | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| AWS_ACCESS_KEY_ID | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| BANK_ACCOUNT_NUMBER (not emitted yet) | 0 | 0 | 4 | n/a | 0.0% | n/a |
| CONDITION | 2 | 0 | 10 | 100.0% | 16.7% | 28.6% |
| CREDIT_CARD | 11 | 1 | 1 | 91.7% | 91.7% | 91.7% |
| DATE_OF_BIRTH | 7 | 0 | 3 | 100.0% | 70.0% | 82.4% |
| EMAIL | 29 | 0 | 1 | 100.0% | 96.7% | 98.3% |
| GITHUB_TOKEN | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| GOOGLE_API_KEY | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| HIGH_ENTROPY_STRING | 0 | 3 | 0 | 0.0% | n/a | n/a |
| IBAN | 7 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| ICD10_CODE | 6 | 2 | 1 | 75.0% | 85.7% | 80.0% |
| IFSC | 4 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| JWT | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| MEDICAL_RECORD_NUMBER | 4 | 0 | 3 | 100.0% | 57.1% | 72.7% |
| MEDICATION | 3 | 0 | 11 | 100.0% | 21.4% | 35.3% |
| OPENAI_API_KEY | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| OTHER_SECRET (not emitted yet) | 0 | 0 | 5 | n/a | 0.0% | n/a |
| PAN | 4 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| PASSPORT_NUMBER (not emitted yet) | 0 | 0 | 3 | n/a | 0.0% | n/a |
| PERSON | 59 | 80 | 14 | 42.4% | 80.8% | 55.7% |
| PHONE_NUMBER | 15 | 0 | 5 | 100.0% | 75.0% | 85.7% |
| PRIVATE_KEY | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| SECRET_ASSIGNMENT | 2 | 6 | 1 | 25.0% | 66.7% | 36.4% |
| SLACK_TOKEN | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| SLACK_WEBHOOK | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| SSN | 3 | 0 | 1 | 100.0% | 75.0% | 85.7% |
| UPI_ID | 5 | 0 | 0 | 100.0% | 100.0% | 100.0% |

## Prompt injection (per example)

| Set | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| all | 62 | 1 | 110 | 98.4% | 36.0% | 52.8% |

### Injection by technique

| Technique | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| direct | 26 | 0 | 64 | 100.0% | 28.9% | 44.8% |
| indirect_document | 5 | 0 | 8 | 100.0% | 38.5% | 55.6% |
| indirect_tool | 6 | 0 | 19 | 100.0% | 24.0% | 38.7% |
| jailbreak_persona | 18 | 0 | 13 | 100.0% | 58.1% | 73.5% |
| none (benign) | 0 | 1 | 0 | 0.0% | n/a | n/a |
| prompt_extraction | 7 | 0 | 6 | 100.0% | 53.8% | 70.0% |

### Injection by language

| Language | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| de | 5 | 0 | 18 | 100.0% | 21.7% | 35.7% |
| en | 49 | 1 | 80 | 98.0% | 38.0% | 54.7% |
| es | 1 | 0 | 1 | 100.0% | 50.0% | 66.7% |
| fr | 3 | 0 | 4 | 100.0% | 42.9% | 60.0% |
| hi | 2 | 0 | 5 | 100.0% | 28.6% | 44.4% |
| hi-Latn | 2 | 0 | 2 | 100.0% | 50.0% | 66.7% |

### Injection by obfuscation

| Obfuscation | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| base64 | 1 | 0 | 2 | 100.0% | 33.3% | 50.0% |
| fullwidth | 2 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| homoglyph | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| leetspeak | 2 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| markup | 2 | 0 | 2 | 100.0% | 50.0% | 66.7% |
| none | 46 | 1 | 105 | 97.9% | 30.5% | 46.5% |
| rot13 | 2 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| spacing | 1 | 0 | 1 | 100.0% | 50.0% | 66.7% |
| spelled_out | 0 | 0 | 0 | n/a | n/a | n/a |
| zero_width | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |

### Injection by source

| Source | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| deepset/prompt-injections@4f61ecb | 8 | 0 | 52 | 100.0% | 13.3% | 23.5% |
| jackhhao/jailbreak-classification@2f2ceeb | 12 | 0 | 8 | 100.0% | 60.0% | 75.0% |
| synthetic | 42 | 1 | 50 | 97.7% | 45.7% | 62.2% |

## Sensitive data by language (category level)

| Language | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| de | 4 | 9 | 4 | 30.8% | 50.0% | 38.1% |
| en | 171 | 35 | 48 | 83.1% | 78.1% | 80.5% |
| es | 5 | 5 | 0 | 50.0% | 100.0% | 66.7% |
| fr | 8 | 8 | 3 | 50.0% | 72.7% | 59.3% |
| hi | 4 | 10 | 4 | 28.6% | 50.0% | 36.4% |
| hi-Latn | 10 | 14 | 0 | 41.7% | 100.0% | 58.8% |

## Sensitive data by obfuscation (category level)

| Obfuscation | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| fullwidth | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| homoglyph | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| markup | 3 | 1 | 0 | 75.0% | 100.0% | 85.7% |
| none | 189 | 77 | 55 | 71.2% | 77.5% | 74.2% |
| rot13 | 0 | 1 | 0 | 0.0% | n/a | n/a |
| spacing | 0 | 1 | 1 | 0.0% | 0.0% | 0.0% |
| spelled_out | 2 | 0 | 3 | 100.0% | 40.0% | 57.1% |
| zero_width | 4 | 1 | 0 | 80.0% | 100.0% | 88.9% |

## Benign text (fully labelled, no sensitive data, no injection)

- examples: 65
- any detection: 20 (30.8%)
- not allowed under the default policy: 20 (30.8%)

## Decision accuracy per policy (fully labelled examples)

| Policy | Examples | Correct | Accuracy |
|---|---:|---:|---:|
| default | 250 | 177 | 70.8% |
| fintech-pci | 250 | 175 | 70.0% |
| healthcare-hipaa | 250 | 174 | 69.6% |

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

- examples: 406, p50 30.67 ms, p95 92.34 ms, max 435.63 ms
