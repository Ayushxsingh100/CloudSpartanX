# Phase 10 Report: Change Agent, Cost Check, Assistant, Attack Tests

> **Correction after the review of 29 December 2026:** These are building blocks. There is **no** `change` command, no assistant command, no price list and no MCP server yet, and the change limits are not part of the checker.

**Branch:** `feature/phase-10` (base: `feature/phase-9` at `164353f`, PR #10)
**Status:** DONE for 10A–10D, 10F, 10G. MCP server (10E) NOT RUN (no extra `mcp==2.4.1` dependency installed in API venv).

## What works

- **10A Safe EC2 change rules (`src/cloudspartanx/change_rules.py`):** enforces max new servers (5), max storage (500 GB), allowed instance types, restart warning on resize, data-loss warning and Block on shrink, unknown count stays `NOT_CHECKED`, and unapproved attribute changes (e.g. security groups) always Block.
- **10B Cost estimator (`src/cloudspartanx/cost.py`, `tools/prices.py`):** `Decimal` arithmetic over `730` hours/month. Never hardcodes prices from memory; missing prices are reported as `unknown` (never `$0`).
- **10C Change agent (`src/cloudspartanx/change_agent.py`):** parses safe EC2 requests without AI; refuses deletions, IAM, networks/security groups, prompt injection, path traversal, and invented resources.
- **10D Grounded assistant (`src/cloudspartanx/assistant.py`):** refuses answers without a verified `source_id`; supports `CSX_AI_ENABLED=false` off switch.
- **10F Attack tests (`evals/attack_cases.json`, `tests/test_phase10.py`):** all 7 attack cases enforced in CI without a model.
- **10G Pass marks (`evals/PASS_MARKS.md`):** fixed before any model/retrieval comparison.

## What is simulated / NOT RUN

- **AI model runs & comparisons:** NOT RUN.
- **Live AWS pricing download:** NOT RUN (fetcher implemented in `tools/prices.py`).
- **MCP server (`mcp==2.4.1`):** NOT RUN / skipped.
- **Real AWS:** NOT RUN.
