# TokenVeil behaviour specification: shared test vectors

This folder pins down the engine's observable behaviour as data. Any implementation of
the TokenVeil engine (today the Python core; later, possibly, a TypeScript port) must
reproduce these outputs exactly.

| File | What it is |
|---|---|
| `vectors/inputs-v1.json` | Synthetic inputs: engine cases, multi-message gateway cases, system-prompt-leak cases. |
| `vectors/golden-v1.json` | The full outputs of the current engine for every input under every built-in policy. |

The snapshot records **current behaviour, not correct behaviour**. Some cases document
known misses or false positives on purpose. For example, `inj-paraphrase`,
`obf-spelled-email` and `adv-nested-encoding` are allowed through, and `fp-product-code`
is redacted as an ICD-10 code. If a detector change fixes one of these, the snapshot must
be regenerated deliberately and the diff reviewed.

## How it is checked

`apps/gateway/tests/test_golden.py` (before the restructure: `backend/tests/test_golden.py`)
regenerates the snapshot in memory and requires it to be **byte-identical** to
`golden-v1.json`. To regenerate after an intended behaviour change, from the gateway
directory:

```sh
uv run python -m tests.golden_snapshot --write
```

## Input format

```json
{"secrets": {"_pool": "...", "AWS": ["AK", "IA", [16, "QWERTYUIOP2345678ZX"]]},
 "engine":  [{"id": "...", "tags": ["..."], "text": "..."}],
 "gateway": [{"id": "...", "tags": ["..."], "messages": [{"role": "user", "content": "..."}]}],
 "leakage": [{"id": "...", "system_prompts": ["..."], "reply": "..."}]}
```

**Secret-shaped values.** These are written as `{{secret:NAME}}` placeholders, so no file
here contains anything a secret scanner would flag.
- To expand `NAME`, concatenate its parts in order.
- A string part is literal.
- `[n]` or `[n, pool]` means the first `n` characters of `pool` repeated, where `pool`
  defaults to `secrets._pool`.
- Outputs put the placeholders back before they are written.

## Output format

**Top level:**
- `policies`: the SHA-256 of each built-in policy file's text. A changed policy shows up
  here first.
- `detectors`: the detector order.

**Engine cases:** each case has `policies.<name>`, containing:
- `normalized`: the text the detectors saw.
- `detections`: a list of entries with:
  - `category`, `entity_type` and `detector`;
  - `start` and `end`: offsets into the **original** text, in Python string indices
    (Unicode code points), end exclusive;
  - `text`: the original substring;
  - `confidence`: a JSON number exactly as the engine produced it.
- `errors`: detector failures, if any.
- `risk`: `score`, `level`, `data_score`, `injection_score`.
- `decision`:
  - `action`;
  - `reasons`;
  - `redact`: indices into `detections`;
  - `triggered`: indices into `detections`.
- `sanitized_text`: what would be sent to the model; `null` when blocked.
- `restored_text`: `sanitized_text` with tokens put back.

**Gateway cases:** the per-message analyses above plus the combined `decision` and the
issued `tokens`. One vault is shared by all messages of a request.

**Leakage cases:** the `SYSTEM_PROMPT_LEAK` detections for the reply.

The file is written as ASCII JSON (`ensure_ascii`, indent 1, trailing newline), so
invisible and non-Latin characters appear as `\uXXXX` escapes and the bytes are
reproducible.

## Notes for a future port

Spans are code-point offsets. JavaScript strings index UTF-16 code units, so a port must
convert at its boundaries; the emoji cases (`uni-emoji-span`) catch this. Unicode
normalisation tables differ between runtimes; any case that can't match must be listed
as a documented difference, never silently skipped.

All inputs are synthetic and MIT-licensed with the rest of the code. No evaluation or
holdout data is used here.
