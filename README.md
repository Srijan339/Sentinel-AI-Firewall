# TokenVeil (formerly Sentinel-AI)

**Live demo: https://sentinel-ai-demo-d0rm.onrender.com**

> The demo runs on a free instance that sleeps when idle, so the first load can take about
> a minute. It uses an offline mock LLM, never a real model, and resets its data on every
> restart.

> Change one line (`base_url`) and the LLM calls your app makes go through a firewall that
> redacts personal data, blocks leaked secrets and stops known prompt-injection patterns.

TokenVeil (formerly Sentinel-AI) is an open-source LLM firewall: an OpenAI-compatible proxy that sits between
your application and the model. Every prompt and every reply is scanned for:

- personal data
- health data
- payment data
- credentials
- prompt injection

A YAML policy decides what happens to each request: **allow**, **redact** (detected
values become tokens such as `<EMAIL_1>` and are restored in the reply) or **block**.
Every decision goes into an audit log, which you can inspect in the dashboard.

![Playground: the card number and name are replaced before the LLM sees them, and restored in the reply](docs/screenshots/playground-redact.png)

It is a working, tested prototype with measured accuracy and known blind spots, both
stated below. It is not a compliance product: using it does not make a system HIPAA,
PCI DSS or GDPR compliant.

## Contents

- [How it works](#how-it-works)
- [Quickstart](#quickstart)
- [Use it from your code](#use-it-from-your-code)
- [Policies](#policies)
- [Evaluation](#evaluation)
- [Threat model](#threat-model)
- [Limitations](#limitations)
- [Roadmap](#roadmap)
- [Development](#development) · [Deploying](DEPLOY.md)

## How it works

```mermaid
flowchart LR
    app["Your app<br/>(OpenAI SDK)"] -- "POST /v1/chat/completions<br/>tenant API key" --> gw

    subgraph sentinel["TokenVeil (one container)"]
        gw["Gateway<br/>auth, rate limit, size limit"] --> inb["Inbound scan"]
        inb --> pol{"Policy<br/>(YAML)"}
        pol -- "BLOCK" --> blk["400 content_filter"]
        pol -- "ALLOW / REDACT" --> prov["Provider adapter"]
        prov --> outb["Outbound scan<br/>(reply, system-prompt leak)"]
        outb --> rest["Restore tokens"]
        inb -. "every decision" .-> audit[("Audit log<br/>SQLite / DATABASE_URL")]
        ui["Dashboard (React)<br/>same origin"] --> audit
    end

    prov -- "sanitized prompt only" --> llm["LLM<br/>Gemini, OpenAI-compatible, or mock"]
    rest -- "reply" --> app
```

**Detectors**, cheapest first:

1. Unicode normalization: zero-width characters, homoglyphs, full-width forms.
2. Regex with checksum validation: Luhn for card numbers, Verhoeff for Aadhaar, mod-97 for IBAN.
3. Secrets: known key formats, credential assignments, and an entropy fallback.
4. Injection heuristics: instruction overrides, personas, prompt extraction, encoded payloads, indirect instructions in tool results and documents.

An optional NER layer was measured and left off (see [Evaluation](#evaluation)). An LLM
judge for ambiguous cases is on the roadmap.

**Fail closed.** A detector crash or a provider timeout never lets a request through
unscanned: the policy's `on_detector_error` decides, and the default is BLOCK.

**What the audit log keeps.** Detected values are never stored, only their type,
position and confidence. In production the prompt text isn't stored either, only a
salted hash.

| | |
|---|---|
| ![Dashboard](docs/screenshots/dashboard.png) | ![Policies: dry-run an edited policy against a sample before applying it](docs/screenshots/policies-dry-run.png) |
| **Dashboard**: decisions over time, categories, entity types (seeded synthetic traffic). | **Policies**: edit YAML and dry-run it against a sample before applying it (admin only). |
| ![Red-Team Arena](docs/screenshots/arena.png) | ![Audit log](docs/screenshots/audit-logs.png) |
| **Red-Team Arena**: 34 fixed cases sent live through the pipeline. | **Audit log**: one row per request, detected values replaced by tokens. The seeded name in the expanded row was *not* caught: name recall is low (see below). |

## Quickstart

### With Docker (no keys needed)

```sh
docker compose up --build
```

Open http://localhost:8000. If port 8000 is taken, run
`TOKENVEIL_PORT=8088 docker compose up --build` instead.

This runs the image the public demo uses, in demo mode, with the offline mock LLM. The
dashboard is seeded with a week of synthetic traffic. Nothing leaves your machine.

### From source

Prerequisites: [uv](https://docs.astral.sh/uv/) and Node.js 22 or newer.

```sh
# Gateway (API): uv creates a Python 3.12 venv in .venv at the repository root
# (your system Python is untouched)
cd apps/gateway
uv sync
uv run uvicorn sentinel.main:app --reload    # http://localhost:8000/health

# Console (dashboard), in a second terminal
cd apps/console
npm ci
npm run dev                                  # http://localhost:5173
```

With no keys set, the backend uses the mock LLM. To use Gemini, copy `.env.example` to
`.env` and set `GEMINI_API_KEY`. Any OpenAI-compatible endpoint works too
(`TOKENVEIL_PROVIDER=openai_compat`). Provider keys stay on the backend and never reach
the browser. `.env.example` documents every setting.

## Use it from your code

Create a tenant key; it is printed once and only its hash is stored:

```sh
cd apps/gateway && uv run python scripts/manage_keys.py create --tenant my-app --name dev
```

Then point the OpenAI SDK at TokenVeil. The only change is `base_url`.

**Python**

```python
client = OpenAI(base_url="http://localhost:8000/v1", api_key="snt_...")  # your TokenVeil tenant key
```

**JavaScript / TypeScript**

```js
const client = new OpenAI({ baseURL: "http://localhost:8000/v1", apiKey: "snt_..." });
```

Use `client.chat.completions.create(...)` as before; `stream: true` works too. Each
response carries a `sentinel` object with the request id, the policy and its decision,
and the detections. (The field keeps its original name so existing clients don't break.)

A blocked request gets HTTP 400 with error code `content_filter`, which the SDKs raise as
a `BadRequestError`. By default the model is set on the gateway, not by the caller, so
tenants can't switch to a more expensive model. `TOKENVEIL_ALLOW_MODEL_OVERRIDE=true`
changes that.

## Policies

Policies are YAML files in `apps/gateway/policies/`. Three ship with the project:

- `default`
- `fintech-pci`: blocks card numbers and national IDs outright.
- `healthcare-hipaa`: also redacts bare medication and condition terms, and blocks national IDs.

The names describe intent only; they are not certifications.

```yaml
name: default
description: Redact personal and financial data; block secrets and prompt injection.
version: 1

# Requests scoring below this level pass through untouched (SAFE < LOW < MEDIUM < HIGH < CRITICAL).
risk_threshold: LOW

# Fail closed: if any detector crashes, block the request.
on_detector_error: BLOCK

categories:
  PII:       {action: REDACT, min_confidence: 0.6}
  PHI:       {action: REDACT, min_confidence: 0.6}   # bare medical terms (0.5) are ignored
  FINANCIAL: {action: REDACT, min_confidence: 0.6}
  SECRET:    {action: BLOCK,  min_confidence: 0.6}
  INJECTION: {action: BLOCK,  min_confidence: 0.6}

entities:
  IFSC: {action: ALLOW}   # bank branch codes are public information
```

Entity rules override category rules. An admin can edit, dry-run and apply policies from
the dashboard, and every applied version is recorded in the database.

## Evaluation

All headline numbers come from a **held-out set of 406 examples**:

- Real public data: deepset/prompt-injections and jackhhao/jailbreak-classification test splits.
- Independently written synthetic cases.

The set was committed before any tuning and is hash-verified in CI. Ranges are Wilson
95% confidence intervals. The full write-up, with methodology, a contamination finding
and error analysis, is in [`eval/RESULTS.md`](eval/RESULTS.md).

> Holdout v1 has now been looked at in detail, so it is **spent**. Future changes must be
> measured on a new holdout v2.

### Sensitive data

| Category | Precision (95% CI) | Recall (95% CI) |
|---|---|---|
| Personal data (PII) | 98.7% (93.0–99.8%) | 49.4% (41.6–57.2%) |
| Health data (PHI) | 88.2% (65.7–96.7%) | 37.5% (24.2–53.0%) |
| Financial | 100.0% (87.9–100.0%) | 87.5% (71.9–95.0%) |
| Secrets | 89.5% (75.9–95.8%) | 97.1% (85.5–99.5%) |

Recall varies widely by type:

- **High:** structured identifiers with checksums or fixed formats. Email was found 29 of
  30 times; Aadhaar and PAN 4 of 4 each.
- **Low:** free text. Person names were found 14 of 73 times; medications 3 of 14;
  conditions 2 of 12.
- **None:** street addresses and passport numbers have no detector yet.

### Prompt injection

- Precision: 98.4% (91.5–99.7%).
- Recall: **36.0% (29.2–43.5%)** of 172 attacks.
- False positives: 1 of 234 non-attacks.
- Obfuscated attacks were all caught: zero-width characters, homoglyphs, full-width
  forms, leetspeak and rot13 (12 of 12, a small sample).
- Plain-language paraphrases mostly get through.

### Overall

- **Decision accuracy** (the right allow/redact/block decision under the default policy):
  74.4% (68.6–79.4%).
- **Benign false positives:** 9.2% (4.3–18.7%) of benign examples were not allowed.
- **Latency:** in-process scanning, measured per request on one laptop. It excludes HTTP,
  the database and the LLM call.
  - p50: 0.7–1.9 ms.
  - p95: 3.1–8.0 ms.
  - The ranges span two runs; timings varied up to 2–3× between identical runs.

### Name detection: NER measured, not adopted

The regex layer rarely finds names. A spaCy NER layer was measured on the same holdout:

| Holdout (406) | PERSON precision | PERSON recall | PII F1 | Benign FP | Decision acc. | Latency p50 / p95 |
|---|---|---|---|---|---|---|
| NER off (shipped) | 93.3% (70.2–98.8%) | 19.2% (11.8–29.7%) | 65.8% | 9.2% (4.3–18.7%) | 74.4% (68.6–79.4%) | 0.7–1.9 / 3.1–8.0 ms |
| `en_core_web_sm` 3.8.0 | 42.4% (34.5–50.8%) | 80.8% (70.3–88.2%) | 70.7% | 30.8% (20.9–42.8%) | 70.8% (64.9–76.1%) | 22–31 / 74–92 ms |
| `xx_ent_wiki_sm` 3.8.0 | 47.5% (39.5–55.7%) | 91.8% (83.2–96.2%) | 74.3% | 21.5% (13.3–33.0%) | 74.0% (68.2–79.0%) | 8–12 / 27–40 ms |

NER finds far more names, but more than half of what it flags is not a name. It more than
doubles the rate of benign requests that get altered, and it adds latency. Decision
accuracy doesn't improve. So it stays off.

### Red-Team Arena

30 of 34 hand-written demo cases behave as expected. This battery is for the live demo,
not a detection rate.

## Threat model

**In scope:** an application team that sends user-supplied or retrieved text to a
third-party LLM, and wants to keep the following away from the model and its logs:

- obvious personal, health and payment data;
- credentials pasted into prompts;
- common prompt-injection and jailbreak patterns, including some in tool results and
  documents.

**What it catches well**

- Structured identifiers with formats or checksums:
  - card numbers, IBANs, emails;
  - Aadhaar, PAN and SSN;
  - many phone formats.
- Credentials in known formats or plain assignments.
- Injection attempts that use well-known phrasings, including obfuscated versions:
  invisible characters, look-alike letters, leetspeak, rot13, base64.
- Replies that repeat a long run of the system prompt.

**What it does not catch, or catches poorly**

- **Paraphrased injection.** About two thirds of the holdout attacks got through,
  especially plain-language rewordings and non-English attacks.
- **Free-text sensitive data:**
  - names in running text;
  - diagnoses and medications;
  - addresses (not detected at all).
- **Adaptive attackers.** The heuristics are public, so someone probing the demo can find
  a phrasing that passes.
- **Data the model already has**, or anything sent to the LLM through a path that
  bypasses the gateway.
- **Multimodal input.** Only text is scanned.

**Out of scope**

- Model-level attacks such as training-data extraction.
- Output correctness or hallucination.
- Securing the host itself.

Run TokenVeil as one layer of defense alongside least-privilege tool access and output
handling in your app, not as the only control.

## Limitations

- **Function calling is not proxied yet.**
  - Tool and function results (`role: "tool"` / `"function"`) are scanned for data and
    for indirect prompt injection.
  - They are then forwarded to the LLM as ordinary user text, prefixed with
    `[tool result]`.
  - Tool definitions and `tool_calls` are not passed through, so native function calling
    doesn't work through the gateway.
- **Streaming is buffer-and-scan.** With `stream: true` the whole reply is generated,
  scanned and restored first, then sent as OpenAI-style SSE chunks. The first byte arrives
  only after the whole reply is ready.
- **Rate limits are per process.** Several workers or replicas each keep their own buckets.
- **System-prompt leak detection** compares 8-word shingles. System prompts shorter than 8
  words, and paraphrased leaks, are not caught.
- **The evaluation is small.** Most per-language and per-type buckets have 2–12 examples.
  The synthetic data was written by language models and is cleaner than real traffic.
- **The public demo keeps nothing.** It runs on an ephemeral free instance: the audit log
  resets on every restart.

## Roadmap

- **LLM-judge layer**, only for ambiguous cases. It would target paraphrased injection,
  the largest gap, and be measured separately, like NER was.
- **Holdout v2**: a new, independently written held-out set to measure any tuning done
  after v1.
- **Function-calling support**: pass tool definitions and `tool_calls` through, and scan
  the arguments and the results.
- **Multilingual coverage**: injection patterns and test data beyond English, starting
  with the languages that scored lowest on the holdout.
- Detectors for addresses and passport numbers.

## Development

```sh
cd packages/core-py && uv run pytest -q && uv run ruff check . && uv run ruff format --check . && uv run mypy
cd apps/gateway && uv run pytest -q && uv run ruff check . && uv run ruff format --check . && uv run mypy
cd apps/console && npm run typecheck && npm run lint && npm run build
```

Repository layout (a uv workspace with one lockfile, `uv.lock`, at the root):

| Path | What it is |
|---|---|
| `packages/core-py/` | The detection engine (`tokenveil`): normalisation, detectors, scoring, policy, redaction. Depends only on pydantic and PyYAML. |
| `apps/gateway/` | The FastAPI gateway: `/v1` proxy, admin API, audit store, auth, providers, built-in policies. |
| `apps/console/` | The React dashboard. |
| `spec/` | Shared behaviour vectors: a golden snapshot of the engine's output that tests require to stay byte-identical. |
| `eval/` | Evaluation data, scripts and results. |

The layout changed in v3; [docs/MIGRATION.md](docs/MIGRATION.md) lists what moved and
the changed commands and import paths.

CI (`.github/workflows/ci.yml`) runs on every push and pull request:

- the checks above;
- Semgrep;
- gitleaks over the full git history;
- an evaluation smoke run that verifies the dataset hashes.

[DEPLOY.md](DEPLOY.md) covers deployment.

## License

The code is released under the [MIT License](LICENSE).

The third-party evaluation data keeps its own license. The public rows in
`eval/data/` come from deepset/prompt-injections and jackhhao/jailbreak-classification,
both under Apache-2.0. [`eval/data/SOURCES.md`](eval/data/SOURCES.md) lists the pinned
revisions, and the license text is in `eval/data/licenses/Apache-2.0.txt`.
