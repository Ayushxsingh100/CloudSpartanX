# CloudSpartanX

CloudSpartanX finds security problems in AWS Terraform code, proposes a fix with an AI (at most 3 tries), and uses a deterministic verification engine to prove the fix does not break working access before anyone merges it. It never changes AWS itself.

> This code is written with an AI coding assistant under the authors' direction.

## What it does and does not do

- **Does:** compare two Terraform folders (`Pass`, `Block`, or `Not checked`), run inside GitHub Actions (`action.yml`), scan simulated or read-only AWS with an enforced allowlist, match findings via state IDs only, propose SSH fixes with RAG notes, open pull requests, and mark fixes **Trusted** only after a second scan.
- **Does not:** apply changes to AWS, auto-fix S3/IAM or downloaded modules, treat unknowns as `Pass`, or send full Terraform state files to an AI model.

## Quick start

```bash
python3.12 -m pip install --no-deps -e ./engine
python3.12 -m pip install -e ".[fake]"

# Compare two Terraform folders (exit codes: 0 Pass, 1 Block, 2 Not checked)
cloudspartanx check --old <old-folder> --new <new-folder>

# Run the full simulated loop (requires Terraform 1.15.8 and hashicorp/aws 6.53.0 mirror)
cloudspartanx demo --mirror <path-to-tf-mirror>
cloudspartanx demo --modules --mirror <path-to-tf-mirror> --export web/data/demo-run.json

# Run the product tests
pytest tests
```

## GitHub Actions check

Copy the workflow from [`docs/GITHUB_ACTION.md`](docs/GITHUB_ACTION.md) (pinned to a full commit SHA). It needs only `contents: read` and no AWS credentials.

## Real-world numbers

- **Public repository trial ([`docs/TRIAL.md`](docs/TRIAL.md)):** 226 AWS Terraform folders from 15 public repositories. **0 real wrong passes** in both runs. Only **2 folders** really improved from `NOT_CHECKED` to `PASS` (**~135 of 226 still `NOT_CHECKED`**; the other 9 folders that left `NOT_CHECKED` timed out on a busy machine).
- **`.tfvars` files:** values set in `.tfvars` / `.tfvars.json` files are not read by the rules, so changed code using them reports **`Not checked`** instead of `Pass`.
- **AI fixes for open SSH ([`docs/AI_RESULTS.md`](docs/AI_RESULTS.md)), local model `phi4-mini:3.8b`:** on 10 new cases, **9 good fixes with the notes and 8 without**. On the 13 earlier cases, **11 and 10**. No dangerous fix was accepted, and no hidden instruction was followed. One run per case is a small sample, so the advantage of the notes is not proven.
- **Retry test (`evals/retry_cases.json`):** 8 cases committed; model runs **NOT RUN** (skipped per user instruction).
- **Rule-based S3 fixes (`s3_fix.py`):** label `"made by a rule, not by AI"`; website/public/unknown buckets go to a person. IAM findings still go to a person.
- **Real AWS:** `--aws` and the scheduled scan/fix actions (`actions/scan/`, `actions/fix/`) were only tested with simulated AWS so far.

## Website (`web/`)

Static Next.js 16 site with a one-click demo at `/` (recorded run plus an in-browser Pyodide checker), GitHub sign-in at `/login`, and a personal run dashboard at `/runs`.

The project pages (`/dashboard`, `/resources`, `/findings`, `/map`, `/guard`, `/approvals`, `/history`, `/settings`) read the API if `NEXT_PUBLIC_API_URL` is set. Without it they show example data. See [`docs/API.md`](docs/API.md).

```bash
cd web && npm ci && npm run build
```

## Optional API & Docker platform (`src/cloudspartanx_api/`)

Beyond the CLI, CloudSpartanX provides an optional FastAPI + PostgreSQL 17 service with row level security, API tokens, background check worker, and Docker Compose (`csx-phase6`). See [`docs/API.md`](docs/API.md) and [`docs/decisions/0001-platform-base.md`](docs/decisions/0001-platform-base.md).

## Documentation

- [`docs/SCOPE.md`](docs/SCOPE.md) — final authority on scope
- [`docs/SCOPE_STATUS.md`](docs/SCOPE_STATUS.md) — step-by-step completion status
- [`docs/API.md`](docs/API.md) — FastAPI, PostgreSQL, and Docker Compose guide
- [`docs/decisions/0001-platform-base.md`](docs/decisions/0001-platform-base.md) — ADR extending beyond `docs/SCOPE.md`
- [`docs/GITHUB_ACTION.md`](docs/GITHUB_ACTION.md) — copyable PR check workflow
- [`docs/AWS_SETUP.md`](docs/AWS_SETUP.md) — minimal read-only IAM policy and `--aws` usage (not yet run against real AWS)
- [`docs/TRIAL.md`](docs/TRIAL.md) — public repository trial results
- [`docs/USER_TRIAL.md`](docs/USER_TRIAL.md) — 15-minute trial for new users
- [`docs/GO_LIVE.md`](docs/GO_LIVE.md) — Supabase + Vercel deployment steps

## License

Apache License 2.0 — see [`LICENSE`](LICENSE). Verification engine adapted from [DAIL](https://github.com/Ayushxsingh100/DAIL) (`dail-v1.0`).

Any third-party material remains subject to its applicable license and attribution obligations.
