# Scope status (`docs/SCOPE.md`)

`docs/SCOPE.md` is unchanged. Status of every build step and every row of its "First version" table:

## Build order (steps 1 to 10)

| Step | Build | Status | Proof |
| --- | --- | --- | --- |
| 1 | Repository setup and engine import | Done | `engine/` imported verbatim from `dail-v1.0`; `git diff --stat origin/main -- engine` is empty |
| 2 | Check command (`Pass`, `Block`, `Not checked`) | Done | `cloudspartanx check` and `tests/test_check.py`, `tests/test_check_review.py` |
| 3 | AWS scan and state file matching | Done | `src/cloudspartanx/scan.py`, `state_map.py`, `tests/test_scan.py`, `tests/test_scan_review.py` |
| 4 | AI fixer with retries | Done | `src/cloudspartanx/fixer.py`, `guide.py`, `tests/test_fix.py`, `tests/test_fix_review.py` |
| 5 | Pull request and second scan | Done | `src/cloudspartanx/propose.py`, `verify.py`, `demo.py`, `tests/test_loop.py`, `tests/test_propose_review.py` |
| 6 | Module support | Done | `src/cloudspartanx/expand.py`, `writeback.py`, `source_copy.py`, `tests/test_modules.py`, `tests/test_phase2_final.py` |
| 7 | S3, IAM, newer SG rule types and more rules | Done | `src/cloudspartanx/rules.py`, `tests/test_new_rules.py`, `tests/test_rules.py`, `tests/test_scan_s3_iam.py` |
| 8 | RAG and the AI tests | Done | RAG was better by one case in each set, a small sample (`docs/AI_RESULTS.md`). `src/cloudspartanx/rag.py` (`RAG_DEFAULT = True`), `knowledge.py`, `evaluate.py`, `evals/results/ollama-phi4-mini-3.8b-cloudspartanx-guide-1.json` |
| 9 | Dashboard, login and demo mode | Done | Static Next.js app in `web/`, `web/data/demo-run.json`, `web/supabase/schema.sql`, `docs/GO_LIVE.md` |
| 10 | Real-world trial | Partly | Public repo trial done (226 folders, 0 wrong passes, 61% of them Not checked, `docs/TRIAL.md`). Real-account AWS scan and outside user feedback are still open (`docs/AWS_SETUP.md`, `docs/USER_TRIAL.md`). |

## First version table

| Area | In the first version | Status | Proof |
| --- | --- | --- | --- |
| AWS | One account, read-only scan | Partly | `--aws` mode with `before-call` allowlist guard implemented and tested in `moto` (`tests/test_aws_mode.py`); not yet run on a real AWS account |
| Resources | DAIL's 9 types, then S3 and IAM | Done | All 9 types + `aws_db_subnet_group` + newer SG rules + S3 + IAM in `rules.py`, `scan.py`, `expand.py` |
| Terraform | Local modules, then downloaded modules | Done | Local and `.terraform/modules/modules.json` expansion in `expand.py` |
| Fixes | GitHub pull requests | Done | Isolated worktree `propose --github` in `propose.py` |
| AI | Agent with RAG, at most 3 tries per problem | Done | `fixer.py` + `guide.py` + `rag.py` (`RAG_DEFAULT = True`), max 3 tries |
| Users | Simple login | Done | GitHub PKCE OAuth via Supabase in `web/app/login/page.tsx` (not online yet, needs the setup in `docs/GO_LIVE.md`) |
| Dashboard | Findings, fixes, proof, history | Done | `web/app/runs/page.tsx`, `web/app/runs/view/page.tsx`, `export.py` |
| Demo | One-click demo with sample account and code | Done | `web/app/page.tsx` with recorded run walkthrough and Pyodide browser checker |
| Operations | Basic logs and error alerts | Open | Append-only hash-chained `history.jsonl` exists; hosted error alerts not yet wired |
