# Changelog

All notable changes are recorded here. No `1.0` tag or release has been published yet.

## Unreleased

- **Phase 15 finished (31 December 2026):** `scan` now reads ECS, both kinds of load balancer, server groups, alarms, NAT gateways, public addresses, instance profiles and roles, and runs the four checks for them. A scan of several regions or of `connections.toml` keeps all findings, and `findings`, `guard check`, `ask`, `impact`, `snapshot diff`, `guardian` and `upload` take it. Snapshots keep four tags and hide account numbers. Repaired: a region outside the home region was never fresh; `impact` did not name load balancers; a half-read list of listener rules counted as read; a set with nothing read showed `0`.

- **Read more real code (Phase 16, 31 December 2026):** `src/cloudspartanx/state_links.py` links snapshot resources to Terraform addresses/files using IDs only (never state values), marking unmatched resources `"not in the code"`. Second-look fix restored accurate `_NETWORK_USERS`/`_NEVER_READ` warnings in `dep_graph.py`.

- **More automatic fixes (Phase 17, 31 December 2026):** `src/cloudspartanx/safe_directions.py` safe-direction table with AWS provider doc links, `cloudspartanx plan-fix` deterministic idempotent edits vs `plan_only` for replacements/dynamic sources, operational warnings, and `acknowledged`/`in_repair` lifecycle helper.

- **Guardian and architect (Phase 20, 31 December 2026):** `cloudspartanx guardian --snapshot|--scan-set [--weekly]` with 7 waste/settings checks (missing reads -> `not_checked`), weekend habit detection, immediate routing for public data stores, and `cloudspartanx architect` with 12 tested setups (no Terraform output).

- **Money guard (Phase 19, 31 December 2026):** `cloudspartanx money today|forecast|whatif|emergency|bill` with `Decimal`-only math, region-strict price lookup, unknown-price `"at least"` totals, gap tracking, exact bill-change decomposition, safe emergency stop commands (`"check first"` for DBs/prod, strict ID regex), and opt-in Cost Explorer guard (`ce:GetCostAndUsage` excluded from `READ_ONLY_OPERATIONS`).

- **Always-awake guard (Phase 18, 31 December 2026):** `cloudspartanx watch` with SQLite state (`watcher.db`), crash-safe lock, pure state machine (unknown never resolves), 3-round blind/recovery alerts, transactional outbox, snooze (<=30 days), Telegram/SMTP/Slack/signed-webhook notifiers with escaping and secret protection, 75% hour warnings, DST-safe night/weekend helpers, `guard starter` (6 disabled rules), and `guard score`.

- **The whole AWS account (Phase 15, 31 December 2026):** multi-region scan sets (`cloudspartanx-scan-set-1`, up to 4 regions concurrently, global S3/IAM scanned once in home region, account-wide CloudTrail check); multi-account `connections.toml` with safe role assumption, CloudFormation template matching `READ_ONLY_IAM_ACTIONS`, and `cloudspartanx connect`; ECS/ELBv2/ELB/ASG/CloudWatch/NAT/EIP/instance-profile snapshot shapes, sanitizers, four three-valued checks, dependency map edges, and `GET /v1/projects/{id}/accounts`.

- **Release preparation (Phase 14, 30 December 2026):** one check of the whole product with the real commands (`tools/release_check.py`); backup and restore of the database (`tools/backup.py`), tried with real containers; `admin check-audit`; measured speed; a new README, a list of packages and licences, and the release list. Repaired: snapshots above 1 MB were refused, now up to 8 MB are taken. The parts adapted from Ward by Vanshdeep Srivastava are named in `NOTICE` and `third_party/ward/README.md`. No version 1.0 and no tag yet.

- **Preparation of an own small model (Phase 11, 29 December 2026):** 1,830 training sentences and a separate test of 306 for all 13 kinds of guard rule, pass marks written before any result, scoring with the product's own check, a training script with a notebook. No model was trained or run. Repaired: a full stop at the end of a name rule was read as a part of the name.

- **Website with real data (Phase 13, 29 December 2026):** the eight project pages read the API: dashboard, resources, findings, map, guard rules, fixes, history and settings. You can accept a finding, write and switch rules, decide about a fix, and manage members and tokens there. Without an API they show saved real answers, marked as example data. The API now also gives the age state of a scan, the test cases of a rule, the reason of an accepted finding, and the cost in a check result.

- **Approvals, drift and messages (Phase 12, 29 December 2026):** approvals for one exact version of a change, in the database (migration `0005`), the API and `cloudspartanx approval`; a merged fix is Trusted only after a later complete scan; `cloudspartanx drift` compares the Terraform state with a snapshot; `cloudspartanx upload`; signed webhook messages from a separate process that is off by default. Nothing is applied to AWS.

- **Change command, cost, assistant and MCP server (Phase 10, 29 December 2026):** the check can now judge more servers, another server type, a larger root disk and a new encrypted disk; `cloudspartanx change` turns a sentence into a checked Terraform change and, with `--github`, into a pull request; monthly cost from the public AWS price list in the report and the pull request comment; `cloudspartanx cost`, `ask` and `mcp`; one switch for all AI models (`CSX_AI_ENABLED`); no real model run.

- **Guard rules in plain English (Phase 9, 29 December 2026):** a sentence becomes a proven rule, a question or a reason why a scan cannot check it; 13 rule types; rules about named resources; an optional AI reader that may only choose a rule type (tested with recorded replies, no real model run); compare rules and try them on old snapshots; saved rules in the API with switching on and off by hash (migration `0004`); rules that are on run on every uploaded snapshot and make findings; `scan --guard-rules` puts broken rules into the existing alert. Partly adapted from Ward by Vanshdeep Srivastava.

- **Repairs of Phases 7 to 13 (29 December 2026):** a scan of another account or region no longer fixes findings; projects and users with findings can be deleted (migration `0003`); the API refuses fields that a snapshot must not hold; late scans, ended suppressions, risk score and paging work; a snapshot file holds its findings; the dependency map knows functions, database subnet groups, route tables and volumes, and always names what no scan reads; guard rules work on real snapshot files, see IPv6 and split ranges, and never say clean for data that was not read; unclear change requests get a question; website pages always say "Example data".

- **Phase 7 (`feature/phase-7`):** stable resource identity, `cloudspartanx-snapshot-1`, coverage-aware diff, finding lifecycle & suppressions, versioned risk score (`risk-table-1`), read-only extended checks (RDS, Lambda with env vars dropped, EBS/S3/KMS, CloudTrail/FlowLogs/S3 logging), migration `0002`, API endpoints with RLS, CLI commands.
- **Phase 8 (`feature/phase-8`):** `cloudspartanx-graph-1` dependency map, cycle-safe reverse impact analysis, four doc-07 scenarios, API endpoints, `cloudspartanx impact` CLI, optional PR `"What this touches"` section.
- **Phase 9 (`feature/phase-9`):** isolated Cloud Custodian runner, strict YAML/policy allowlist, 8 typed templates, programmatic edge-case verifier, `cloudspartanx guard check` CLI.
- **Phase 10 (`feature/phase-10`):** safe EC2 change rules, `Decimal` cost estimator (never guesses prices), change-request planner, grounded read-only assistant, attack cases, evaluation pass marks.
- **Phase 12 (`feature/phase-12`):** CRLF-normalized fix versioning, strict approval state machine, pre-use verifier, read-only drift detection, post-merge `Trusted` rule, signed HTTPS-only SSRF-safe webhook helper, `docs/decisions/0002-apply.md`.
- **Phase 13 (`feature/phase-13`):** 8 Next.js App Router pages under `web/` with explicit `Example data` banner, CSV formula neutralization, `https:`-only links, in-memory token input.
- **Phase 11 (`feature/phase-11`):** deterministic synthetic dataset maker with honest grouped split, model-free verifier scorer, prepared QLoRA script (NOT RUN), data card, model card.
- **Phase 14 (`feature/phase-14`):** `tools/release_check.py`, security summary, user guide, changelog, scope status, release checklist.
