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

## What works today (Phase 1)

- `cloudspartanx check --old <folder> --new <folder> [--json <file>]` — Pass (0), Block (1), or Not checked (2).
- `cloudspartanx scan --code <folder> --fake [--state <file>]` — simulated deploy, read-only scan, ID-only matching to Terraform file and line.
- `cloudspartanx fix --code <folder> --address <addr> [--model scripted|ollama:<model>|gemini:<model>] [--mirror <folder>]` — up to 3 tries reusing the engine's `llm` package and an extra SSH private-range guard.
- `cloudspartanx propose --old <folder> --new <folder> --sg <addr> [--dry-run|--github]` — re-verifies the exact files before preparing a pull request.
- `cloudspartanx verify --code <folder> --sg <addr> --fake` — second scan confirming the problem is gone before marking the fix **trusted**.
- `cloudspartanx demo` — runs the entire loop on a temporary copy of `demo/terraform/`.
- Append-only, hash-chained history log (`.cloudspartanx/history.jsonl`).

## How to install, run the demo, and test

```bash
# Install engine and product (add .[fake] for simulated AWS commands)
python3.12 -m pip install --no-deps -e ./engine
python3.12 -m pip install -e ".[fake]"

# Run the full Phase 1 demo (requires Terraform 1.15.8 and a hashicorp/aws 6.53.0 mirror)
cloudspartanx demo --mirror <path-to-tf-mirror>

# Run the product tests
pytest tests
```

## Current limits (Phase 1)

- **Fake AWS only** (`moto` simulated deploy); real AWS accounts are refused.
- **One problem type:** `SSH_OPEN_TO_INTERNET`.
- **No Terraform modules:** folders with `module` blocks are reported as Not checked.
- **PostgreSQL on port 5432 only** for app-to-database reachability checks.

## Scope and documentation

- Final scope: [`docs/SCOPE.md`](docs/SCOPE.md) (authoritative over all archived documents in `docs/archive/`).
- Verification engine: adapted from [DAIL](https://github.com/Ayushxsingh100/DAIL) (`dail-v1.0`), the Dependency-Aware Invariant Ledger research engine. See [`engine/ORIGIN.md`](engine/ORIGIN.md).

## License

Apache License 2.0 — see [`LICENSE`](LICENSE).
