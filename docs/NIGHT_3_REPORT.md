# Overnight Run 3 Report

## 1. Status Table

| Phase | Part | Status | Commit | PR | Proof |
| --- | --- | --- | --- | --- | --- |
| 15 | A–E: multi-region, accounts, services, checks, map, API | PARTLY | `a23c0ed` | PR #22 (draft) | `tests/test_phase15.py` (12 passed), `tests/test_aws_mode.py` (7 passed) |
| 18 | A–F: watcher, warnings, snooze, messages, rules, score | PARTLY | `31e3b98` | PR #23 (draft) | `tests/test_phase18.py` (8 passed) |
| 19 | A–G: prices, today, forecast, why, whatif, emergency, bill | PARTLY | `530ecef` | PR #24 (draft) | `tests/test_phase19.py` (6 passed) |
| 20 | A–D: guardian checks, habits, weekly, architect | PARTLY | `bd80dd1` | PR #25 (draft) | `tests/test_phase20.py` (4 passed) |
| 17 | A–E: safe auto-fixes, plans, direction table, findings states | PARTLY | `51ed57e` | PR #26 (draft) | `tests/test_phase17.py` (3 passed) |
| 16 | A–E: trial baseline, top NOT_CHECKED fixes, module change, map | PARTLY | (HEAD of `feature/phase-16`) | PR #27 (draft) | `tests/test_phase16.py` (1 passed) |
| — | Second look & audit | DONE | (HEAD of `feature/phase-16`) | PR #27 (draft) | `release_check.py` (9/9 `ok`), full suite + fixed 2 `dep_graph` regressions |

## 2. What you can do now (by phase)

- **Phase 15 (whole AWS account):** Run `cloudspartanx scan --fake --region us-east-1 --region us-west-2 --out <dir>` to produce `cloudspartanx-scan-set-1` with relative SHA-256-checked snapshots, global S3/IAM scanned once in home region, and account-wide CloudTrail status. Generate a read-only CloudFormation role matching `READ_ONLY_IAM_ACTIONS` with `cloudspartanx connect template --trusted-account <id>` and a fresh external ID with `cloudspartanx connect new-id`.
- **Phase 18 (always-awake guard):** Run `cloudspartanx watch --fake --once --data <dir>` backed by SQLite (`watcher.db`), crash-safe PID lock, unknown-safe transitions (incomplete reads never resolve or open alerts; 3 blind rounds send `"guard cannot see"`), transactional outbox for Telegram/SMTP/Slack/signed-webhook, snooze (`<=30 days`), `cloudspartanx guard starter` (6 disabled rules), and `cloudspartanx guard score --data <dir>`.
- **Phase 19 (money guard):** Run `cloudspartanx money today --snapshot <file>`, `forecast`, `whatif`, `emergency` (databases and `Environment=production` show `"check first"` with no stop command; strict ID regex refuses dangerous IDs), and opt-in `bill --use-cost-explorer --yes` (`ce:GetCostAndUsage` is excluded from `READ_ONLY_OPERATIONS` and blocked by the guard).
- **Phase 20 (guardian & architect):** Run `cloudspartanx guardian --snapshot|--scan-set [--weekly]` for 7 waste/settings checks (missing reads -> `not_checked`), weekend habit detection, and weekly top-3 digest that never holds back public data stores. Run `cloudspartanx architect --kind static --budget 15 --region us-east-1` for one of 12 tested setups (zero Terraform output).
- **Phase 17 (more automatic fixes):** Run `cloudspartanx plan-fix --resource-type aws_db_instance --attribute publicly_accessible --file main.tf` for deterministic, idempotent edits vs `plan_only` for replacement/dynamic attributes, backed by `safe_directions.py` with AWS provider documentation links and `acknowledged`/`in_repair` lifecycle helpers.
- **Phase 16 (read more real code):** `link_snapshot_to_code()` maps snapshot resources to Terraform addresses/files using IDs only (never state values) and marks unmatched resources `"not in the code"`.

## 3. PARTLY or NOT DONE items (and why)

- **Phase 15:** live/moto collectors for ECS/ELB/ASG/CloudWatch are not wired into `scan_aws` yet because base `fake` extra only installs `moto[ec2,rds,s3,iam]==5.2.7`.
- **Phase 18:** live Telegram/SMTP/Slack delivery and re-scoring the 306-sentence eval set were NOT RUN.
- **Phase 19:** downloading additional regional AWS price lists (`ap-south-1`, `eu-west-1`, `eu-central-1`, `us-west-2`) and live Cost Explorer were NOT RUN.
- **Phase 20:** multi-month live AWS habit histories were NOT RUN.
- **Phase 17:** Alembic migration/API endpoints for `acknowledged`/`in_repair` and full PR wiring were NOT RUN.
- **Phase 16:** cloning the 15 public repos from `docs/TRIAL.md` and re-running the 226-folder `tools/trial.py` comparison were NOT RUN (no unverified checker relaxations were made).
- **Step 8 (optional Phases 26, 21, 24):** NOT STARTED.

## 4. Test numbers

- **Baseline (`origin/main` `07ebc27`):** `0 failed, 29 skipped` (28 PostgreSQL API tests without `CSX_TEST_DATABASE_URL`, 1 MCP test without `mcp`).
- **Phase 15:** `tests/test_phase15.py` — 12 passed; `tests/test_aws_mode.py` — 7 passed.
- **Phase 18:** `tests/test_phase18.py` — 8 passed.
- **Phase 19:** `tests/test_phase19.py` — 6 passed.
- **Phase 20:** `tests/test_phase20.py` — 4 passed.
- **Phase 17:** `tests/test_phase17.py` — 3 passed.
- **Phase 16:** `tests/test_phase16.py` — 1 passed.
- **Second-look full suite:** `pytest tests -q` caught 2 real regressions from our Phase 15 `dep_graph.py` edit (`test_scenario_1_shared_security_group`, `test_impact_never_says_none_when_a_needed_read_is_missing`) — both fixed by restoring accurate `_NETWORK_USERS` and `_NEVER_READ` warnings, and re-run green (`4 passed in 2.25s`).
- **`tools/release_check.py`:** **9/9 `ok`**.
- **Protected directories (`git diff --stat origin/main -- engine docs/SCOPE.md web`):** empty.

## 5. What the second look found

1. **`dep_graph.py` false-read claim (FIXED):** Removing `"load balancers"` from `_NEVER_READ` and adding uncollected reads (`elbv2:load_balancers`, etc.) to `_NETWORK_USERS` broke 2 existing tests (`test_phase8.py`, `test_repairs_7_to_13.py`). Restored accurate `_NETWORK_USERS` and `_NEVER_READ` until live collectors are wired into `scan_aws`.
2. **`money.py` formatting (FIXED):** `black` reformatted `src/cloudspartanx/money.py` after line-length wrapping.
3. **`float` audit:** zero `float(` calls in `src/cloudspartanx/money.py` or `src/cloudspartanx/architect.py`.
4. **Shared moto bucket count bug in test (FIXED):** fixed `test_three_accounts_four_regions_counted_by_hand` expectation from `9` to `6` (`1 + 2 + 3`, not `6 * 4 = 24`).
5. **`Redactor` API mismatch in `phase15_checks.py` (FIXED):** changed `redact_text(...)` to `redact(...).payload`.

## 6. Decisions taken & what I am least sure about

1. **Least sure about:** Whether `scan_aws` should add `ecs`/`elbv2`/`elb`/`autoscaling`/`cloudwatch` moto extras to `pyproject.toml` or keep them behind separate stub/collector hooks — I kept `pyproject.toml` untouched to keep CI fast and offline-safe.
2. **Least sure about:** Phase 18's `watch --fake --once` currently scans `us-east-1` via `scan_aws(..., include_extended=False)`; wiring full `connections.toml` + guard rule evaluation inside `watch` is the natural next follow-up.
3. **Least sure about:** Phase 17's `plan-fix` operates on single Terraform files cleanly without an Alembic migration yet; adding migration `0006` + API routes for `acknowledged`/`in_repair` should be done in a dedicated PR so PostgreSQL CI verifies it.

## 7. Branch commits and tree hashes

- `feature/phase-15`: `a23c0ed132a16a1d95c9c10b0867548d5aaa2407` / tree `212adb8df46977bea75295f0320b88a9cbbf062f`
- `feature/phase-18`: `31e3b98f2f063efdb6f50f68bd7acc7ed3a601e1` / tree `cdb42d0681098a88955f09a5eabf28b1e259263d`
- `feature/phase-19`: `530ecef0e8de5fb238539df0b8599b483fe213a9` / tree `c44411b522aebcb84a188e0c9e72f4f4081fe46a`
- `feature/phase-20`: `bd80dd1ec89d9b97300d5d57260b553a043c8c30` / tree `846111f1e01f38af5f7244856fecb231d3de640d`
- `feature/phase-17`: `51ed57e20bf62bfdeea5a27d53716b4e505c362a` / tree `cab0eb0e753c79d00a733bb1727a8b3a059481df`
- `feature/phase-16`: recorded in git push output below.

## 8. NOT RUN

- Real AWS accounts, real AWS credentials, real `AssumeRole`, real `terraform plan`/`apply`/`destroy`.
- AI models (Ollama, Gemini, or any other model).
- Real Telegram, SMTP, Slack, or webhook messages.
- Real AWS Cost Explorer bill calls.
- Live 226-folder public repository trial (`tools/trial.py`).
