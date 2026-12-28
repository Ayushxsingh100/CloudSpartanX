# Phase 8 Report: Dependency Map and Impact

**Branch:** `feature/phase-8` (base: `feature/phase-7` at `9f452d6`, PR #8)
**Status:** DONE.

## What works

- **8A Dependency map (`src/cloudspartanx/dep_graph.py`):** `cloudspartanx-graph-1` built from snapshot + optional Terraform/state edges without mutating the snapshot. Code-only nodes marked `code_only`; missing references kept as `unknown`; disagreements between AWS and Terraform preserved in `conflicts`.
- **8B Reverse impact analysis:** traverses dependent -> dependency in reverse (who depends on the resource), max depth 6, max 2,000 nodes, cycle-safe. Incomplete/partial/failed/stale snapshots never return `none found` or `limited` (they return `unknown` or `at least ...`).
- **8C Four doc-07 scenarios:** shared security group, DB reached via SG rule, shared IAM role, and incomplete/stale data — all verified in `tests/test_phase8.py`.
- **8D CLI, API, and PR body:** `cloudspartanx impact --snapshot ... --resource ...`, `GET /v1/projects/{id}/graph`, `GET /v1/projects/{id}/impact` (404 for non-members), and optional informational `"What this touches"` section in `src/cloudspartanx/propose.py`.

## What is simulated / NOT RUN

- **Real AWS:** NOT RUN.
- **AI models:** NOT RUN.
