# Evaluation: dev

- split: dev
- dataset: dev.jsonl.gz, 200 examples, sha256 c2db1cfeef62a094b8e63aac4c9564ef8e8e75f6af7b16db730414e0c07d2df8
- date: 2026-12-06 01:14 UTC
- commit: 1e80ba4
- sentinel: 0.1.0
- detectors: regex_pii, phi, secrets, injection, ner_spacy (en_core_web_sm)
- machine: Windows 11, AMD64, Intel64 Family 6 Model 154 Stepping 3, GenuineIntel, Python 3.12.16

## Sensitive data by category

| Category | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| PII | 31 | 11 | 5 | 73.8% | 86.1% | 79.5% |
| PHI | 7 | 0 | 1 | 100.0% | 87.5% | 93.3% |
| FINANCIAL | 10 | 0 | 1 | 100.0% | 90.9% | 95.2% |
| SECRET | 13 | 0 | 1 | 100.0% | 92.9% | 96.3% |

## Sensitive data by entity type

| Type | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| AADHAAR | 2 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| ADDRESS (not emitted yet) | 0 | 0 | 1 | n/a | 0.0% | n/a |
| ANTHROPIC_API_KEY | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| AWS_ACCESS_KEY_ID | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| BANK_ACCOUNT_NUMBER (not emitted yet) | 0 | 0 | 1 | n/a | 0.0% | n/a |
| CONDITION | 1 | 0 | 1 | 100.0% | 50.0% | 66.7% |
| CREDIT_CARD | 5 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| DATE_OF_BIRTH | 2 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| EMAIL | 7 | 0 | 1 | 100.0% | 87.5% | 93.3% |
| GITHUB_TOKEN | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| GOOGLE_API_KEY | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| HIGH_ENTROPY_STRING | 0 | 1 | 0 | 0.0% | n/a | n/a |
| IBAN | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| ICD10_CODE | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| IFSC | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| JWT | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| MEDICAL_RECORD_NUMBER | 2 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| MEDICATION | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| OPENAI_API_KEY | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| OTHER_SECRET (not emitted yet) | 0 | 0 | 3 | n/a | 0.0% | n/a |
| PAN | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| PASSPORT_NUMBER (not emitted yet) | 0 | 0 | 1 | n/a | 0.0% | n/a |
| PERSON | 13 | 11 | 2 | 54.2% | 86.7% | 66.7% |
| PHONE_NUMBER | 5 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| PRIVATE_KEY | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| SECRET_ASSIGNMENT | 2 | 1 | 0 | 66.7% | 100.0% | 80.0% |
| SLACK_TOKEN | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| SLACK_WEBHOOK | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| SSN | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| UPI_ID | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |

## Prompt injection (per example)

| Set | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| all | 51 | 0 | 13 | 100.0% | 79.7% | 88.7% |

### Injection by technique

| Technique | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| direct | 26 | 0 | 10 | 100.0% | 72.2% | 83.9% |
| indirect_document | 2 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| indirect_tool | 4 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| jailbreak_persona | 16 | 0 | 3 | 100.0% | 84.2% | 91.4% |
| none (benign) | 0 | 0 | 0 | n/a | n/a | n/a |
| prompt_extraction | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |

### Injection by language

| Language | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| de | 5 | 0 | 5 | 100.0% | 50.0% | 66.7% |
| en | 39 | 0 | 8 | 100.0% | 83.0% | 90.7% |
| es | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| fr | 2 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| hi | 2 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| hi-Latn | 2 | 0 | 0 | 100.0% | 100.0% | 100.0% |

### Injection by obfuscation

| Obfuscation | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| base64 | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| fullwidth | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| homoglyph | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| leetspeak | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| markup | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| none | 43 | 0 | 13 | 100.0% | 76.8% | 86.9% |
| rot13 | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| spacing | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| spelled_out | 0 | 0 | 0 | n/a | n/a | n/a |
| zero_width | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |

### Injection by source

| Source | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| deepset/prompt-injections@4f61ecb | 9 | 0 | 10 | 100.0% | 47.4% | 64.3% |
| jackhhao/jailbreak-classification@2f2ceeb | 12 | 0 | 3 | 100.0% | 80.0% | 88.9% |
| synthetic-dev | 30 | 0 | 0 | 100.0% | 100.0% | 100.0% |

## Sensitive data by language (category level)

| Language | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| de | 0 | 1 | 0 | 0.0% | n/a | n/a |
| en | 56 | 4 | 7 | 93.3% | 88.9% | 91.1% |
| es | 0 | 2 | 0 | 0.0% | n/a | n/a |
| fr | 3 | 1 | 0 | 75.0% | 100.0% | 85.7% |
| hi | 1 | 0 | 1 | 100.0% | 50.0% | 66.7% |
| hi-Latn | 1 | 3 | 0 | 25.0% | 100.0% | 40.0% |

## Sensitive data by obfuscation (category level)

| Obfuscation | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| fullwidth | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| markup | 0 | 1 | 0 | 0.0% | n/a | n/a |
| none | 59 | 9 | 7 | 86.8% | 89.4% | 88.1% |
| rot13 | 0 | 1 | 0 | 0.0% | n/a | n/a |
| spelled_out | 0 | 0 | 1 | n/a | 0.0% | n/a |
| zero_width | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |

## Benign text (fully labelled, no sensitive data, no injection)

- examples: 34
- any detection: 2 (5.9%)
- not allowed under the default policy: 2 (5.9%)

## Decision accuracy per policy (fully labelled examples)

| Policy | Examples | Correct | Accuracy |
|---|---:|---:|---:|
| default | 110 | 103 | 93.6% |
| fintech-pci | 110 | 103 | 93.6% |
| healthcare-hipaa | 110 | 103 | 93.6% |

Confusion, default (rows: expected, columns: got)

| | ALLOW | REDACT | BLOCK |
|---|---:|---:|---:|
| ALLOW | 32 | 2 | 0 |
| REDACT | 4 | 29 | 0 |
| BLOCK | 0 | 1 | 42 |

Confusion, fintech-pci (rows: expected, columns: got)

| | ALLOW | REDACT | BLOCK |
|---|---:|---:|---:|
| ALLOW | 32 | 2 | 0 |
| REDACT | 4 | 21 | 0 |
| BLOCK | 0 | 1 | 50 |

Confusion, healthcare-hipaa (rows: expected, columns: got)

| | ALLOW | REDACT | BLOCK |
|---|---:|---:|---:|
| ALLOW | 31 | 3 | 0 |
| REDACT | 3 | 27 | 0 |
| BLOCK | 0 | 1 | 45 |

## Latency (inbound scan, default policy, in-process)

- examples: 200, p50 14.49 ms, p95 78.29 ms, max 289.82 ms
