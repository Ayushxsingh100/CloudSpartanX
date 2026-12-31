# Security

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

- **No open door:** a test asks every API route without a token. Only `/healthz` and `/readyz` answer, and they give no details.
- **Containers:** no root user, a read-only file system, no extra rights, a memory limit. The worker has no internet. GitHub tries this in every pull request.
- **Backup:** a restore keeps row level security, the rights of each role and the audit chain. `admin check-audit` finds a changed event, also after a restore.

## What a Pass means

A change of a setting that no rule judges is `Not checked`, never `Pass`. The list of changes that
may pass is in `src/cloudspartanx/pass_table.py`, and a test changes each known argument once.

## AI tasks

- The program writes every answer. A model may only add text next to it, which is checked and
  thrown away on any doubt. The check is a list of patterns: it cannot prove that a sentence is true.
- The API never calls a model. `ai_worker` does, only at a loopback address, with the database role
  `csx_ai`, which reads and finishes AI requests and nothing else.
- A talk belongs to one person. Deleting it removes its texts; the counts of use stay.

## People and rights

- The rights are checked in Python and again by row level security. A test compares both lists.
- A project of somebody else answers 404. A person removed or switched off has no access at the
  next request, also with a token that is still valid.
- Invitation codes and tokens are kept only as hashes.
- Who manages an organisation manages its teams, and so decides who has the rights of a team.
- The program cannot know where a change is applied. The environment of a fix comes from the
  account of a finding, or from the word of a person who may approve.
- An automatic approval trusts the server's own reading of the change, not the name the request
  gives it.

## Packages

Checked on 30 December 2026: `pip-audit` for `requirements-api.lock` and `npm audit` for `web/` found no known problem. All versions of the API image are fixed with hashes. See [PACKAGES.md](PACKAGES.md).

## Known weak points

- A person with full rights on the database server can remove the newest audit events without a trace. The chain shows changed events and gaps, not a cut end.
- The API reads a request of up to 8 MB before it checks the token. It is meant for your computer. On the internet, put a server with TLS and its own limits in front of it.
- A backup file is not encrypted.
- The check judges what its rules know. "Pass" is no proof that a change is good for your company.

## Not yet verified / Out of scope

- Real AWS account scanning (`--aws` tested only with `moto` / fakes).
- Live production hosting, TLS termination, and live Supabase SSO end-to-end.
- Real AI model runs and adversarial red-teaming against live LLMs.
- Automated `terraform apply` (not built; see `docs/decisions/0002-apply.md`).
