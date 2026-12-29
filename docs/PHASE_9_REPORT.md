# Phase 9 Report: Guard Rules in Plain English

> **Correction after the review of 29 December 2026:** `guard check` now works on a real snapshot file. Before the repair, 7 of the 8 rule types could not. The rules in plain English, switching on, alerts and the worker job are **not built**. The real Cloud Custodian was run on the proof cases on 29 December 2026: it gives the same answers, except that it does not see a port that is opened to the internet in two halves, and it cannot judge "all traffic". Our own check decides.

**Branch:** `feature/phase-9` (base: `feature/phase-8` at `c8e8795`, PR #9)
**Status:** DONE (Cloud Custodian separate venv runner prepared; not executed with live `c7n` install locally to avoid downloading extra deps in the API venv).

## What works

- **9A Isolated runner (`tools/guard/runner.py`, `tools/guard/requirements.txt`):** pins `c7n==0.9.53`, `cryptography==50.0.1`, `boto3==1.43.103` in its own environment. Disables `botocore.client.BaseClient._make_api_call` before policy load; enforces 1 MB policy and 5,000 resource limits.
- **9B Strict allowlist (`src/cloudspartanx/guard_policy.py`):** custom safe YAML loader rejecting aliases and duplicate keys; allows only `name`, `resource`, `filters`, `description`; blocks `actions`, `mode`, `vars`, `query`, `value_from`, unknown filters, nesting > 4, and backtracking regexes. Pre-checks missing fields even inside `not`.
- **9C Typed templates (`src/cloudspartanx/guard_templates.py`):** 8 templates (`gpu_max_hours`, `max_instance_type`, `no_open_port`, `rds_encrypted`, `rds_min_backup_days`, `unattached_volume`, `no_public_rds`, `name_matches_pattern`) plus refusal of uncheckable metrics rules (e.g. idle/unused servers).
- **9D Programmatic verifier (`src/cloudspartanx/guard_verifier.py`):** generates breach/compliant/edge/missing-field test cases from the typed spec; catches nearly-right policies (5h vs 6h, `lt` vs `gt`); hash-pins verified policies so unverified/changed rules cannot be switched on.
- **9E Evaluator & CLI (`src/cloudspartanx/guard_eval.py`, `cloudspartanx guard check`):** stale/partial snapshots never return `clean`; missing fields return `not_checked`.

## What is simulated / NOT RUN

- **AI rule generation:** NOT RUN (no model runs during overnight task).
- **Live Cloud Custodian venv execution:** NOT RUN locally (runner tested directly for AWS-call refusal; policy validation/eval/verifier run in pure Python).
- **Real AWS:** NOT RUN.
