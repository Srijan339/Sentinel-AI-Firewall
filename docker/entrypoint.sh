#!/bin/sh
# Container start-up: optionally seed demo traffic into an empty database, then serve.
set -eu

if [ "${SENTINEL_SEED_DEMO:-false}" = "true" ]; then
    # Synthetic traffic through the mock LLM, spread over the last week so the
    # dashboard has a shape. Skipped when the database already has rows.
    python scripts/seed_demo.py --if-empty \
        --requests "${SENTINEL_SEED_REQUESTS:-300}" --spread-hours 168
fi

exec uvicorn sentinel.main:app --host 0.0.0.0 --port "${PORT:-8000}" --no-server-header
