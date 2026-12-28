# ADR 0001: Platform base (API, PostgreSQL, Docker)

**Date:** 2026-12-28  
**Status:** Accepted

## Decision

The project owner decided to extend CloudSpartanX beyond the CLI-only boundary of `docs/SCOPE.md` by adding an optional platform layer in a separate package `src/cloudspartanx_api/`:

- **API:** FastAPI + Uvicorn + Pydantic v2 under `/v1`, returning `application/problem+json` errors.
- **Database:** PostgreSQL 17 with plain-SQL Alembic migrations, three roles (migration owner, `csx_api`, `csx_worker`), forced row level security (`SET LOCAL app.user_id`), and an append-only per-project SHA-256 hash-chained `audit_events` table.
- **Worker:** Separate polling process using `FOR UPDATE SKIP LOCKED`, fencing tokens, 120-second subprocess timeout with stripped environment, and ephemeral `job_inputs` (deleted on completion or after 1 hour).
- **Packaging & Containers:** Optional `api` dependency group in `pyproject.toml`. `cloudspartanx` never imports `cloudspartanx_api`. Multi-stage non-root Docker image and `compose.yaml` (`csx-phase6`).
- **Existing website:** `web/` and the live Supabase project remain untouched.

## Safety guarantees kept from `docs/SCOPE.md`

- `engine/` stays unchanged.
- An unknown is never a pass.
- No AWS credentials, state files, passwords, or plain tokens are stored.
- People are stored only with a random UUID, provider subject ID, and display name (no email).
