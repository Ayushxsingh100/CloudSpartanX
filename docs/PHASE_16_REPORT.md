# Phase 16 Report: Read More Real Code

## What works

- **State-to-code map links (`src/cloudspartanx/state_links.py`):** links snapshot resources to Terraform addresses and files using IDs only (never state attribute values), marking unmatched resources `"not in the code"`.

## Simulated vs real / NOT RUN

- **NOT RUN:** shallow-cloning the 15 public repositories from `docs/TRIAL.md` and re-running the 226-folder `tools/trial.py` baseline/comparison (skipped to avoid large external repo downloads during the run and keep checker rules conservative — no unverified relaxations).
- **NOT RUN:** servers-inside-modules edits in `change` command.
