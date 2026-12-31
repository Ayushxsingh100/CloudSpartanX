# Phase 17 Report: More Automatic Fixes

## What works

- **Safe-direction table (`src/cloudspartanx/safe_directions.py`):**
  - Explicit table with AWS Terraform provider doc links, `safe_value`, `replaces`, `restarts`, and user warnings.
  - `judge_direction()` returns `PASS` only for the exact safe direction, `BLOCK` for the reverse, and `NOT_CHECKED` for mixed/unlisted changes.
- **Auto-fix vs plan-only (`plan_or_fix_attribute()`, `cloudspartanx plan-fix`):**
  - Deterministic edits for `publicly_accessible = false`, `backup_retention_period = 7`, `deletion_protection = true`, `enable_key_rotation = true`, and `enable_logging = true`.
  - Idempotent: running twice makes no change the second time.
  - Includes operational warnings (external cutoff for DB non-public, possible restart for backups).
  - Replacement attributes (`storage_encrypted`, `encrypted`) and dynamic values (variable/module/loop) always return `plan_only` with `allow_pr=False`.
- **Finding repair lifecycle (`apply_finding_repair_state()`):**
  - `acknowledged` hides nothing; `in_repair` requires a `fix_id`; newer fix supersedes the older fix's approval; `refuse_fix` reopens; only `complete_scan_clean` marks `fixed`.

## Simulated vs real / NOT RUN

- **NOT RUN:** Alembic migration/API endpoints for `acknowledged`/`in_repair` (pure helper only so far), live PR creation via `gh`, non-22 ingress auto-fix wiring into `s3_fix.py`.
