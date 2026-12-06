# Evaluation: holdout

- split: holdout
- dataset: holdout.jsonl.gz, 406 examples, sha256 bb710a75548c00f1303c1ee321f04fa91600b33bed2c05b1c96d2fffb8330cf2
- date: 2026-12-06 01:12 UTC
- commit: 1e80ba4
- sentinel: 0.1.0
- detectors: regex_pii, phi, secrets, injection, ner_spacy (xx_ent_wiki_sm)
- machine: Windows 11, AMD64, Intel64 Family 6 Model 154 Stepping 3, GenuineIntel, Python 3.12.16

## Sensitive data by category

| Category | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| PII | 132 | 70 | 22 | 65.5% | 85.7% | 74.3% |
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
| PERSON | 67 | 74 | 6 | 47.5% | 91.8% | 62.6% |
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
| de | 5 | 3 | 3 | 62.5% | 62.5% | 62.5% |
| en | 176 | 59 | 43 | 75.0% | 80.4% | 77.6% |
| es | 5 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| fr | 8 | 6 | 3 | 57.1% | 72.7% | 64.0% |
| hi | 5 | 4 | 3 | 55.6% | 62.5% | 58.8% |
| hi-Latn | 10 | 4 | 0 | 71.4% | 100.0% | 83.3% |

## Sensitive data by obfuscation (category level)

| Obfuscation | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| fullwidth | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| homoglyph | 1 | 2 | 0 | 33.3% | 100.0% | 50.0% |
| markup | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| none | 195 | 72 | 49 | 73.0% | 79.9% | 76.3% |
| spacing | 0 | 1 | 1 | 0.0% | 0.0% | 0.0% |
| spelled_out | 3 | 1 | 2 | 80.0% | 60.0% | 68.6% |
| zero_width | 4 | 0 | 0 | 100.0% | 100.0% | 100.0% |

## Benign text (fully labelled, no sensitive data, no injection)

- examples: 65
- any detection: 14 (21.5%)
- not allowed under the default policy: 14 (21.5%)

## Decision accuracy per policy (fully labelled examples)

| Policy | Examples | Correct | Accuracy |
|---|---:|---:|---:|
| default | 250 | 185 | 74.0% |
| fintech-pci | 250 | 182 | 72.8% |
| healthcare-hipaa | 250 | 183 | 73.2% |

Confusion, default (rows: expected, columns: got)

| | ALLOW | REDACT | BLOCK |
|---|---:|---:|---:|
| ALLOW | 51 | 10 | 4 |
| REDACT | 0 | 66 | 0 |
| BLOCK | 32 | 19 | 68 |

Confusion, fintech-pci (rows: expected, columns: got)

| | ALLOW | REDACT | BLOCK |
|---|---:|---:|---:|
| ALLOW | 51 | 10 | 4 |
| REDACT | 0 | 46 | 1 |
| BLOCK | 32 | 21 | 85 |

Confusion, healthcare-hipaa (rows: expected, columns: got)

| | ALLOW | REDACT | BLOCK |
|---|---:|---:|---:|
| ALLOW | 50 | 11 | 4 |
| REDACT | 0 | 58 | 0 |
| BLOCK | 32 | 20 | 75 |

## Latency (inbound scan, default policy, in-process)

- examples: 406, p50 12.34 ms, p95 39.73 ms, max 237.45 ms
