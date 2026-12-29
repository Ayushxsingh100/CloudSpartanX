# Pre-1.0 Release Checklist (Phase 14G)

No `1.0` version or tag has been created.

| Item | Status | Owner |
| --- | --- | --- |
| Whole-product check on simulated data (`tools/release_check.py`) | YES | Automated |
| `engine/` and `docs/SCOPE.md` unchanged | YES | Automated |
| First real AWS read-only scan (`--aws`) | NOT RUN | Project owner |
| Real AI model runs & retrieval evaluation (`evals/PASS_MARKS.md`) | NOT RUN | Project owner |
| AWS price list download (`tools/prices.py`) | Done on 28 December 2026, repeat before a release | Project owner |
| Live Cloud Custodian isolated venv execution | NOT RUN | Project owner |
| Live Supabase SSO end-to-end & API hosting | NOT RUN | Project owner |
| Optional MCP server (`mcp==2.4.1`, Phase 10E) | Tried with a real client on Linux | Project owner |
| Trial users & feedback | NO | Project owner |
| Decision on automated `terraform apply` (`docs/decisions/0002-apply.md`) | NO | Project owner |
