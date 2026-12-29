# Phase 7 Report: Inventory, Findings, and Risk

> **Correction after the review of 29 December 2026:** The rows "Lambda" and "snapshot" changed: see "Repairs" in the changelog.

**Branch:** `feature/phase-7` (base: `origin/main` at `d0d597c`)
**Status:** DONE (DB/API tests run in CI `api` job against PostgreSQL 17; local DB tests skipped because `CSX_TEST_DATABASE_URL` is unset).

## What works

- **7A Stable identity (`src/cloudspartanx/identity.py`):** deterministic resource key from provider, HMAC-SHA256 keyed account hash (plus last 4 digits only), region (omitted as `global` for `s3` and `iam`), service, type, and AWS ID. Missing required fields return `None` (Not checked).
- **7B Snapshots (`src/cloudspartanx/snapshot.py`):** `cloudspartanx-snapshot-1` format with strictly allowlisted attributes (only `Name` tag, no UserData, no policy text, no Lambda env vars) and per-read coverage (`complete`, `partial`, `failed`, `not_asked`). Wired to `cloudspartanx scan --snapshot-out`.
- **7C Snapshot diff (`src/cloudspartanx/snapshot.py`, `cloudspartanx snapshot diff`):** classifies `added`, `removed`, `changed`, `unchanged`, `unknown`. A resource is marked `removed` only when its read coverage is `complete` in the new snapshot; different accounts or regions are refused; freshness is always reported (`fresh`, `stale`, `partial`, `unknown`).
- **7D Finding lifecycle (`src/cloudspartanx/findings_lifecycle.py`):** deterministic SHA-256 fingerprint, states (`open`, `fixed`, `reopened`, `suppressed`), suppression validation (reason required, `<= 180` days, auto-reopens on expiry), older scans never overwrite newer state, partial scans never mark findings fixed, append-only events.
- **7E Risk score (`src/cloudspartanx/risk.py`):** versioned `risk-table-1` (0–100, capped). Line items sum to raw score; unknown inputs never lower the score and label it `"at least <N>"`.
- **7F Extended checks (`src/cloudspartanx/checks_ext.py`, `aws_session.py`, `docs/AWS_SETUP.md`):** RDS (public, unencrypted, no backups, no deletion protection), Lambda (public URL without auth, public policy, outdated runtime — `Environment` dropped immediately on read), EBS encryption, S3 default encryption, customer KMS rotation, CloudTrail, VPC flow logs, S3 access logs. All read-only allowlisted; missing permissions report Not checked and continue; `scan_aws` keeps `include_extended=False` by default so older setups and callers remain unchanged.
- **7G DB, API, CLI:** Alembic migration `0002_phase7_inventory.py` (plain SQL, up/down, no `%`, RLS, least-privilege grants, append-only `finding_events`), endpoints under `/v1/projects/{id}/snapshots`, `/resources`, `/findings`, `/suppress` (concurrency-safe with `tx_lock`, <=100 snapshots per project keeping last complete), and file-only CLI commands `cloudspartanx snapshot diff` and `cloudspartanx findings`.

## Verification

- **Real output (targeted pytest after `scan_aws` backward-compatibility fix):**
  `19 passed` in `test_new_rules.py`, `test_scan.py`, `test_scan_review.py`, `test_scan_s3_iam.py`, `test_phase7.py`.
- **Ruff:** `All checks passed!`
- **Black:** formatted cleanly.
- **Engine & SCOPE.md:** untouched (`git diff --stat origin/main -- engine docs/SCOPE.md` empty).

## What is simulated / NOT RUN

- **Real AWS:** NOT RUN (no AWS account or credentials used).
- **AI models:** NOT RUN (Phase 7 requires no model).
- **PostgreSQL 17 tests locally:** NOT RUN (`CSX_TEST_DATABASE_URL` not set locally; runs in GitHub Actions `api` job).
