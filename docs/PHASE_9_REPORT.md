# Phase 9 Report: Guard Rules in Plain English

> **State on 29 December 2026:** finished except for the points under "Not done". The sections further down describe the first version of 28 December.

## What was added on 29 December

- **Plain English without AI (`guard_words.py`):** a sentence gives a rule, a question, or a reason why a scan cannot check it. A word that is not understood, an exception, a second condition or a wish in the other direction gives a question. On the 200 example sentences of Ward, 70 were read, all of them correctly, and 130 gave a question or a reason. 57 of those are about tags, regions or usage, which a scan does not hold.
- **AI reader (`guard_ai.py`, only with `--model`):** the model may only name a rule type and its values, at most 3 tries. Numbers and names must be in the sentence. It gets no resource. Tested with recorded replies. Real model: **NOT RUN**.
- **Rule types:** 13 instead of 8, and rules about named resources. Each is proven on made-up cases before it is saved.
- **Readback:** the text "It checks this" is made by code from the policy.
- **Saved rules (migration `0004`, `guard_routes.py`):** save, change, delete, switch on and off, try, replay, compare. Only an owner or approver may change something. Switching on needs the hash of the version that the person looked at. A change makes a new version that is not on.
- **Running:** every uploaded snapshot is checked against the rules that are on. Broken rules become findings with the normal states. A resource that could not be judged keeps its finding. A rule that is switched off closes its findings, which is not the same as fixed.
- **Alerts:** `scan --guard-rules` and the input `guard-rules` of the scan action put broken rules into the findings file, so the one existing alert issue shows them. There is no automatic fix for them, except where the normal scan finds the same problem.

## Different from the plan

- Rules run directly when a snapshot is uploaded, and not as a job of the worker. This needs only our own evaluator, takes little time, and leaves no moment where a snapshot is stored and its rules have not run.
- Cloud Custodian is a second opinion in `tools/guard/`. It is not in the image. Our own evaluator decides, because Custodian does not see a port that is opened in two halves and says nothing about missing values.

## Not done

- A run with a real AI model.
- The export of examples for Phase 11, which belongs to that phase.
- A page for guard rules on the website that reads the API (Phase 13).
- A run on real AWS.

# First version (28 December)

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
