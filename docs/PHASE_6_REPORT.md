# Phase 6 Report

| Part | Status | Commit |
| --- | --- | --- |
| Start (worktree, venv, Docker check) | DONE | base `9778c39` (`origin/feature/phase-5`) |
| Part A (PostgreSQL schema, roles, RLS, audit) | DONE | `ecd0c2d`, `d9ae751`, `63a08f5`, `c069a88`, review fix commit |
| Part B (tokens, JWKS JWT, admin, RBAC) | DONE | `ecd0c2d`, review fix commit |
| Part C (FastAPI `/v1` endpoints and limits) | DONE | `ecd0c2d`, `d9ae751`, review fix commit |
| Part D (PostgreSQL background job worker) | DONE | `ecd0c2d`, review fix commit |
| Part E (Dockerfile, Compose, dev_env, smoke test, docs) | DONE | `ecd0c2d`, review fix commit |
| Part F (PR comment support in `action.yml`) | DONE | `ecd0c2d`, review fix commit |
| Part G (`tests/api/` and CI jobs) | DONE | `ecd0c2d`, `63a08f5`, review fix commit |
| Part H (decisions, full tests, draft PR, report) | DONE | `ecd0c2d`, review fix commit |

## Review Fixes Applied

- **Docker startup and smoke test:** Fixed `script_location = %(here)s` in `alembic.ini` so migrations run from the installed package inside the image. At `c069a88`, the `containers` CI check only built the image and validated Compose config — it did **not** start the containers. The updated `containers` check now runs `docker compose -p csx-phase6 up --build -d --wait` and `tools/compose_smoke.py` (safe Pass, open SSH Block, non-root UID `10001`, worker has no internet).
- **Database second wall (RLS):** Tightened policies across `users`, `api_tokens`, `projects`, `members`, `runs`, `jobs`, `job_inputs`, `audit_events`, and `idempotency_keys` to enforce the role table inside PostgreSQL. Narrow `SECURITY DEFINER` helpers (`csx_find_token`, `csx_sign_in`, `csx_append_audit`) replace broad table access.
- **Audit hash chain:** All API and worker audit events now go through `csx_append_audit` under a per-project advisory lock, keeping the chain unbroken after server checks.
- **Race conditions:** Added `tx_lock` advisory locks for concurrent owner demotions (`members`) and concurrent `Idempotency-Key` requests. Stored only `{"id": ...}` behind idempotency keys so deleted runs are never resurrected.
- **Limited tokens:** Project-scoped or read-only tokens can see and revoke only themselves and cannot mint tokens or delete the account.
- **Retry of failed checks:** `POST /v1/projects/{id}/jobs/{id}/retry` now accepts `old_files`/`new_files` again (because ephemeral inputs are deleted on failure) and resets `attempts = 0`.
- **PR comments:** `_own_login` handles `401`/`403` on `/user` for the default `GITHUB_TOKEN` (assuming `github-actions[bot]`), checks the PR head SHA to skip stale runs, paginates comments, and escapes `:`. Tested with a fake GitHub only.
- **Smaller fixes:** Stricter bundle path validation, NUL rejection, scrubbing 12-digit account numbers and emails (including `severity`), redacting route paths in request logs, returning `not_checked` reasons from worker, worker heartbeat healthcheck, `--no-access-log`, `.env.example`, and hashed `requirements-api.lock` for offline `--require-hashes` image builds.

## Not Verified

- Pull request comments have been tested only with a fake GitHub (`tests/test_pr_comment.py`).
- Docker containers were verified in GitHub Actions only (`docker` is not installed locally on this Windows host).
- AI model runs (Ollama/Gemini/etc.): **NOT RUN** (excluded).
- Live AWS, live Supabase, and real deployment: **NOT RUN**.
- `engine/`, `docs/SCOPE.md`, `web/`, and `feature/phase-5`: **unchanged**.
