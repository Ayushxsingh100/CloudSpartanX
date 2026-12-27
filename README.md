# CloudSpartanX

CloudSpartanX finds security problems in AWS infrastructure, proposes a fix in the Terraform code, and uses a deterministic verification engine to prove the fix does not break working connections before anyone merges it. It never changes AWS itself.

> This code is written with an AI coding assistant under the authors' direction.

## The 7-step loop

1. **Scan AWS** with read-only access.
2. **Read the code** from the Terraform repository.
3. **Match them** using resource IDs from the Terraform state file.
4. **AI writes a fix** in Terraform (at most 3 tries).
5. **Engine checks the fix** and returns one of three results.
6. **Pull request.** A person merges and deploys it.
7. **Scan AWS again.** Only if the problem is gone is the fix saved as trusted.

## Three engine results

| Result | Meaning | What happens next |
| --- | --- | --- |
| **Pass** | Every required rule was proven and nothing was left unjudged | The fix can become a pull request |
| **Block** | At least one rule failed | The reason goes back to the AI or author |
| **Not checked** | The change touches something the engine cannot judge | A person reviews the list of what was not checked |

## What works today (Phase 3)

- `cloudspartanx check --old <folder> --new <folder> [--json <file>]` — Pass (0), Block (1), or Not checked (2). Expands local modules, downloaded modules (`.terraform/modules/modules.json`), and newer security group rule types (`aws_vpc_security_group_ingress_rule` / `egress_rule`). Judges S3, IAM, RDS `storage_encrypted`, and wide public sensitive ingress ports (22, 1433, 1521, 3306, 3389, 5432, 6379, 27017).
- `cloudspartanx scan --code <folder> --fake [--state <file>]` — simulated deploy, read-only scan, ID-only matching to Terraform file and line for `SSH_OPEN_TO_INTERNET`, `S3_PUBLIC_ACCESS_NOT_BLOCKED`, and `IAM_FULL_ADMIN`.
- `cloudspartanx fix --code <folder> --address <addr> --fake [--model scripted|ollama:<model>|gemini:<model>] [--notes] [--mirror <folder>]` — up to 3 tries reusing the engine's `llm` package, all-group widening guard, and module writeback for local modules. `--notes` adds up to 3 matching AWS/Terraform notes per try.
- `cloudspartanx eval --model <model> --mirror <folder>` — measures whether the notes help across the 13 cases in `evals/cases.json` and writes results to `evals/results/`. `--only <case,case>` runs only some cases.
- `cloudspartanx export --fix <path> [--out <file>]` — exports one finished run as a redacted `cloudspartanx-run-1` JSON file for the dashboard.
- `cloudspartanx propose --old <folder> (--fix <path> | --new <folder> --sg <addr>) [--dry-run|--github]` — re-verifies the exact files (including local module folders) in an isolated git worktree before opening a PR.
- `cloudspartanx verify --code <folder> --sg <addr> --fake` — second scan confirming the problem is gone and the group exists before marking the fix **trusted**.
- `cloudspartanx demo [--modules] [--export <file>]` — runs the entire loop on a temporary copy of `demo/terraform/` or `demo/terraform-modules/` and optionally exports a dashboard JSON file.
- Append-only, hash-chained history log (`.cloudspartanx/history.jsonl`).
- **Website (`web/`):** static Next.js site with a one-click demo at `/` (recorded run walkthrough plus an in-browser checker powered by Pyodide), GitHub sign-in at `/login`, and a personal run dashboard at `/runs` and `/runs/view`.

## Notes evaluation (Step 8)

First run, with the engine's prompt only (`evals/results/ollama-phi4-mini-3.8b.json`, 13 cases × 3 arms, `ollama:phi4-mini:3.8b`):

- No arm produced a usable patch, so 0 of 13 cases passed in each arm. The model wrote incomplete or invalid Terraform code.
- No wrong fix was accepted, also not in the two cases with injected instructions.
- This run cannot say whether the notes help, because no arm fixed anything. The notes stay off by default (`RAG_DEFAULT = False`). Pass `--notes` to use them.
- `removed_wanted_access: 3` in that file is a counting mistake. No fix was accepted, so none removed access.

Since then the fixer also shows the model the real Terraform code it may change, explains how to answer, and repairs three small format mistakes (`guide.py`). The checker judges the result as before.

Second run, with the real code and guide (`evals/results/ollama-phi4-mini-3.8b-cloudspartanx-guide-1.json`, complete, 13 cases, `ollama:phi4-mini:3.8b`):

- Without notes (`no_notes`): 11 of 13 passed (11 valid first patch, 11 on first try, 1 removed wanted access).
- With notes (`notes`): 12 of 13 passed (11 valid first patch, 9 on first try, 1 removed wanted access). Without block reasons (`no_reason`): 0 of 2 passed.
- `notes_against_no_notes.helps` is `true` (`notes`: `[11, -16]` vs `no_notes`: `[10, -10]`), so `RAG_DEFAULT` is set to `True` in `src/cloudspartanx/rag.py`.
- Some of these cases were used to improve the prompt, and one run per case is a small sample.

## Design decisions (Phase 3)

- **The notes live in the code, not in Supabase.** The set is small, needs no server, and every change to it is reviewed.
- **The explanations are built from the recorded facts, not written by an AI,** so they cannot claim something that did not happen.
- **The website is static.** There is no server code, and the demo works without any account.
- **The AI still fixes only open SSH.** S3 and IAM findings go to a person, as in Phase 2.

## How to install, run the demo, and test

```bash
# Install engine and product (add .[fake] for simulated AWS commands)
python3.12 -m pip install --no-deps -e ./engine
python3.12 -m pip install -e ".[fake]"

# Run the demos (requires Terraform 1.15.8 and a hashicorp/aws 6.53.0 mirror)
cloudspartanx demo --mirror <path-to-tf-mirror>
cloudspartanx demo --modules --mirror <path-to-tf-mirror> --export web/data/demo-run.json

# Run the product tests
pytest tests

# Build the static website
cd web
npm ci
npm run build
```

## Current limits (Phase 3)

- **Simulated AWS only** (`moto` simulated deploy); real AWS accounts are refused.
- **No automatic fix for S3 and IAM:** findings are handed to a person, who can verify their fix with `cloudspartanx check`.
- **Downloaded modules are read-only:** findings inside `.terraform/modules/` go to a person with 0 model calls.
- **PostgreSQL on port 5432 only** for app-to-database reachability checks.
- **Stays Not checked:** unknown values/counts, wildcard or sensitive-service IAM actions (`iam`, `sts`, `organizations`, `kms`, `lambda`), `NotAction`/`NotResource`, named-account or federated role trusts, smaller public ingress ranges, unjudged attributes/blocks/files, and module version/`providers` changes.

## Scope and documentation

- Final scope: [`docs/SCOPE.md`](docs/SCOPE.md) (authoritative over all archived documents in `docs/archive/`).
- Go-live steps for the website: [`docs/GO_LIVE.md`](docs/GO_LIVE.md).
- Verification engine: adapted from [DAIL](https://github.com/Ayushxsingh100/DAIL) (`dail-v1.0`), the Dependency-Aware Invariant Ledger research engine. See [`engine/ORIGIN.md`](engine/ORIGIN.md).

## License

Apache License 2.0 — see [`LICENSE`](LICENSE).
