# v3 restructure: migration notes

The repository moved from `backend/` + `frontend/` to a monorepo layout. Detection
behaviour is unchanged: the golden snapshot (`spec/vectors/golden-v1.json`) is
byte-identical before and after every step. The live deployment still builds from the
root `Dockerfile` with the same `render.yaml`.

## Layout

| Before | After |
|---|---|
| `backend/sentinel/detectors/`, `backend/sentinel/engine/` | `packages/core-py/src/sentinel_core/detectors/`, `.../engine/` |
| `backend/` (FastAPI app, store, auth, providers, policies, scripts, tests) | `apps/gateway/` |
| `frontend/` | `apps/console/` |
| `backend/uv.lock` | `uv.lock` at the root (one uv workspace) |
| (new) | `pyproject.toml` at the root: workspace definition only |
| (new) | `spec/`: shared behaviour vectors |

`sentinel_core` and the distribution name `sentinel-firewall-core` are **working names**.
They will change once the product name is decided, before anything is published. The
package carries the `Private :: Do Not Upload` classifier, so PyPI refuses an accidental
upload.

## Breaking changes and what to do

| What changed | Before | After |
|---|---|---|
| Engine imports | `from sentinel.detectors.X import ...`, `from sentinel.engine.X import ...` | `from sentinel_core.detectors.X import ...`, `from sentinel_core.engine.X import ...` |
| Default detector list | `default_detectors(settings)` in `sentinel.detectors.registry` | `default_detectors(enable_ner=..., enable_llm_judge=...)` in `sentinel_core.detectors.registry`; the gateway passes its settings in `sentinel.services` |
| Backend commands | run from `backend/` | run from `apps/gateway/` (same commands: `uv run uvicorn sentinel.main:app --reload`, `uv run pytest`, ...) |
| Core tests | part of the backend suite | `packages/core-py/`: `uv run pytest` there |
| Frontend commands | run from `frontend/` | run from `apps/console/` (same npm scripts) |
| Virtualenv | `backend/.venv` | `.venv` at the repository root (shared by the workspace). Delete the old `backend/.venv`. |
| Local `.env` | repo-root `.env`, then `backend/.env` | repo-root `.env`, then `apps/gateway/.env`. Move a `backend/.env` there. |
| Default local SQLite file | `backend/sentinel.db` | `apps/gateway/sentinel.db` (move the old file to keep local data) |
| Eval (from the repository root) | `uv run --project backend python eval/run.py` | `uv run --project apps/gateway python eval/run.py` (same for `eval/arena.py`) |
| uv project name | `sentinel-ai-backend` | `sentinel-ai-gateway` |

Unchanged:
- the HTTP API and its paths;
- environment variable names;
- `render.yaml`, and the Dockerfile's location and container layout (`/app/backend`,
  `/app/static`, the entrypoint);
- policy files and their format;
- the console UI.

## Checklist

Each step is its own commit. After each step: full test suite, ruff, mypy, the golden
snapshot check, and Semgrep, gitleaks and the personal-data grep before committing.

- [x] 0. Baseline recorded: tests, CI, eval dev, Arena, Docker `/health`.
- [x] 1. Golden snapshot and shared vectors committed (`spec/`).
- [x] 2. Detector audit; tests added for real gaps only.
- [x] 3. `git mv frontend apps/console`. Update Dockerfile, .dockerignore, CI, eval/arena,
      the playground-preset test. Check: build, lint, typecheck, Docker build.
- [x] 4. `git mv backend apps/gateway`. Update the pyproject (readme, mypy paths), config
      `.env` paths, Dockerfile, .dockerignore, CI, eval, script usage lines. Check: tests,
      golden, Docker build and smoke test.
- [x] 5. uv workspace at the root; lock moved, with the resolved versions **identical**
      (diffed).
- [x] 6. Extract `packages/core-py` (`sentinel_core`): move detectors and engine, split
      `default_detectors` from `Settings`, update imports, move the pure core tests,
      core CI. Check: both suites, golden, eval dev identical, Arena 30/34, Docker
      smoke test.
- [x] 7. Docs: README, DEPLOY.md, `.env.example`, this file.
- [ ] 8. Final checks: Docker `/health`, `/api/analyze`, Arena, CI on the branch.
