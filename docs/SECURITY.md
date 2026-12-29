# Security Summary (Phase 14B)

## Protected

- **Engine isolation:** `engine/` is untouched and only decides Pass / Block / Not checked. Unknown values never become Pass.
- **Read-only AWS allowlist:** `src/cloudspartanx/aws_session.py` enforces a `before-call` allowlist of `Describe`/`List`/`Get` settings calls only.
- **No secrets stored:** Lambda `Environment` variables are dropped immediately on read. Account IDs are stored as HMAC-SHA256 keyed hash + last 4 digits. API tokens are stored as SHA-256 hashes (max 90 days) and never placed in `localStorage`.
- **Database isolation:** PostgreSQL Row Level Security enforces project membership and role rules with `SET LOCAL app.user_id`. `audit_events` and `finding_events` are append-only.
- **Guard policy allowlist:** Custom YAML loader rejects aliases and duplicate keys; forbids `actions`, `mode`, `vars`, `query`, `value_from`, and backtracking regexes. `tools/guard/runner.py` disables `BaseClient._make_api_call` before policy load.
- **Approvals:** an approval counts for one exact version and needs a Pass from the server. A database trigger checks the same rules again. `approval verify` answers no on every error.
- **Drift:** only listed fields are read from a state file, and findings hold no values.
- **Webhook SSRF defense:** off by default. HTTPS only; connects to the checked address, follows no redirects, and refuses private, loopback, link-local, multicast, reserved, and cloud metadata IPs (`169.254.169.254`).
- **Website:** an API token that is typed in stays in the memory of the page. The API address must be `https`, or this computer. An answer of an unknown shape is an error. Data is shown as text and never as HTML.
- **CSV injection defense:** `web/lib/platform.ts` prefixes `=`, `+`, `-`, `@` with `'`.

## Not yet verified / Out of scope

- Real AWS account scanning (`--aws` tested only with `moto` / fakes).
- Live production hosting, TLS termination, and live Supabase SSO end-to-end.
- Real AI model runs and adversarial red-teaming against live LLMs.
- Automated `terraform apply` (not built; see `docs/decisions/0002-apply.md`).
