# TokenVeil (formerly Sentinel-AI): one container, frontend and API on the same origin.
# Base images are pinned by digest; update them deliberately, not by accident.

# ---- 1. Frontend: build the static bundle --------------------------------------------
FROM node:24.23.0-slim@sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f AS frontend
WORKDIR /src
COPY apps/console/package.json apps/console/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY apps/console/ ./
RUN npm run build

# ---- 2. Backend dependencies: a locked virtualenv, no dev tools ----------------------
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS backend
COPY --from=ghcr.io/astral-sh/uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never
# The repository is a uv workspace: the lockfile and workspace definition live at the
# root. The venv is created at /app/backend/.venv, the path the runtime stage uses.
ENV UV_PROJECT_ENVIRONMENT=/app/backend/.venv
WORKDIR /app
COPY pyproject.toml uv.lock ./
COPY apps/gateway/pyproject.toml apps/gateway/
COPY packages/core-py/pyproject.toml packages/core-py/
# Third-party dependencies first (cached until the lockfile changes) ...
RUN uv sync --frozen --no-dev --package tokenveil-gateway --no-install-workspace
# ... then the detection engine, installed as a regular (non-editable) package, so the
# runtime stage needs only the venv, not the packages/ sources.
COPY packages/core-py/README.md packages/core-py/
COPY packages/core-py/src packages/core-py/src
RUN uv sync --frozen --no-dev --package tokenveil-gateway --no-editable

# ---- 3. Runtime ----------------------------------------------------------------------
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

RUN groupadd --system --gid 10001 tokenveil \
    && useradd --system --uid 10001 --gid tokenveil --home-dir /app --shell /usr/sbin/nologin tokenveil \
    && mkdir -p /app/data \
    && chown tokenveil:tokenveil /app/data

WORKDIR /app/backend
COPY --from=backend /app/backend/.venv /app/backend/.venv
COPY apps/gateway/sentinel ./sentinel
COPY apps/gateway/policies ./policies
COPY apps/gateway/scripts ./scripts
COPY --from=frontend /src/dist /app/static
COPY docker/entrypoint.sh /app/entrypoint.sh

# Safe, key-free defaults. Production settings (SENTINEL_ENV, secrets, proxies) come
# from the platform's environment, never from the image.
ENV PATH="/app/backend/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TOKENVEIL_STATIC_DIR=/app/static \
    DATABASE_URL=sqlite:////app/data/sentinel.db \
    PORT=8000

USER tokenveil
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen(f\"http://127.0.0.1:{os.environ.get('PORT', '8000')}/health\", timeout=4)"]

ENTRYPOINT ["sh", "/app/entrypoint.sh"]
