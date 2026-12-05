# Sentinel-AI

> Change one line (`base_url`) and every LLM call your company makes is protected against
> data leaks and prompt injection.

Sentinel-AI is an open-source LLM firewall / AI gateway: a drop-in, OpenAI-compatible
proxy that sits between your app and any LLM. It scans prompts for PII, PHI, financial
data, secrets and prompt injection, applies a YAML policy (allow / redact / block), and
logs every decision.

> **Status: early rebuild, in progress.** Only the foundations exist right now: the
> backend skeleton, a deterministic mock LLM, and the frontend shell. Detection, the
> proxy, the dashboard and the benchmark are being built in phases. This README will only
> state results that have been measured.

## Quickstart (local, no API keys needed)

Prerequisites: [uv](https://docs.astral.sh/uv/) and Node.js 20+.

```sh
# Backend: uv creates a Python 3.12 venv in backend/.venv (your system Python is untouched)
cd backend
uv sync
uv run uvicorn sentinel.main:app --reload    # http://localhost:8000/health

# Frontend, in a second terminal
cd frontend
npm ci
npm run dev                                  # http://localhost:5173
```

With no keys set, the backend uses a built-in mock LLM, so everything runs offline. To use
Gemini, copy `.env.example` to `.env` and set `GEMINI_API_KEY`. The key stays on the
backend and is never sent to the browser.

## Development

```sh
cd backend && uv run pytest -q && uv run ruff check . && uv run mypy
cd frontend && npm run typecheck && npm run lint && npm run build
```

## Limitations

Known gaps, stated plainly:

- **Function calling is not proxied yet.** Tool and function results (`role: "tool"` /
  `"function"`) are scanned for data and for indirect prompt injection, then forwarded to
  the LLM as ordinary user text prefixed with `[tool result]`. Tool definitions and
  `tool_calls` are not passed through, so native function calling does not work through
  the gateway yet.
- **Streaming is buffer-and-scan.** With `stream: true` the full reply is generated,
  scanned and restored first, then sent as OpenAI-style SSE chunks. The first byte arrives
  only after the whole reply is ready.
- **Rate limits are per process.** Several workers or replicas each keep their own buckets.
- **System-prompt leak detection** compares 8-word shingles, so system prompts shorter
  than 8 words and paraphrased leaks are not caught.

## License

To be decided.
