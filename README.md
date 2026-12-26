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

## What works today

- **Step 1:** Engine imported verbatim from DAIL `dail-v1.0` into `engine/` (see [`engine/ORIGIN.md`](engine/ORIGIN.md)).
- Steps 2–5 are implemented in Phase 1 (this README is updated at the end of step 5).

## Scope and documentation

- Final scope: [`docs/SCOPE.md`](docs/SCOPE.md) (authoritative over all archived documents in `docs/archive/`).
- Verification engine: adapted from [DAIL](https://github.com/Ayushxsingh100/DAIL) (`dail-v1.0`), the Dependency-Aware Invariant Ledger research engine.

## License

Apache License 2.0 — see [`LICENSE`](LICENSE).
