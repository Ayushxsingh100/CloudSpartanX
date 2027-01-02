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

## Connections

- Secrets of connections are only in the environment of the sender. They are not stored, logged or
  returned. A test searches the whole database and all output for them.
- The sender sends only with https to public addresses, connects to the address it checked and
  follows no redirect. `CSX_SENDER_ALLOW_LOCAL=1` also allows `http` to this computer, for tests.
  Never set it on a server.
- The API cannot check a signature of GitHub, because it has no secret. It keeps what came, at
  most 100 waiting per connection, and the sender checks the raw bytes before reading them.
- What comes from outside can only mark a known fix as merged, wish for a scan, or add findings
  that are shown apart and count for nothing.

## The website

- The website only shows API answers as text. It checks their form and never runs them as HTML.
- Every new table has row level security. News, notes and search follow the same membership rules as
  the other routes, and a token of one project sees only that project.
- For the page of a fix the worker keeps the changed attributes. A value is kept only for an
  attribute that a rule judges, names with words like `password` or `secret` never, and the whole
  check result is redacted before it is saved.
- The worker may now also read snapshots, findings and fixes, to make planned reports.
- Notes are redacted before they are saved. A removed note is hidden; its versions stay in the
  database.

## Watching the product

- Numbers carry no name, ID or organisation. They are served on their own address, not by the API.
  The database gives the programs totals only.
- Log lines hold IDs and short references, no names, secrets, account numbers or content of
  requests. Traces hold route templates and results, no content and no SQL values.
- Audit events are never changed. They are removed only together with their whole organisation,
  when its owner deletes it.
- Retention never removes the audit or findings.
- Known weak points: an owner of a project can end all tokens of a person who has done something in
  that project, also tokens that the person uses elsewhere. Every program computes the audit chains
  again when asked for numbers; with a very large audit this gets slow. An address of
  `CSX_METRICS_ADDRESS` that others can reach shows the totals to them.

## Added on the second day

- Names of organisations and teams hold no control or direction characters. Names of projects are
  not checked this way yet.
- What `upload` prints from a cloud has control characters replaced.
- `tools/try_locally.py` is for trying on your own computer only. Its database asks no password, so
  anybody who can use this computer can read it.
- When a role is taken away, approvals of people who can no longer decide end in the same step.

- A release is started by hand. It signs with GitHub's own identity of the run: no signing key is
  saved anywhere. A pull request builds the same image and publishes nothing.
- The Kubernetes files give no program the token of the cluster, no administrator user and no
  writable file system, and deny all traffic that no rule allows. The secrets are only named.
- A stage `production` does not start with a missing or dangerous setting.
- The operator commands print no password and no key. `backup` gives the password to `pg_dump` in
  its environment. A backup file holds names, findings and token hashes: keep it private.
- `stop-messages` holds the messages of the sender. A sender of an older version does not see it.

- Google Cloud is read with `GET` only, on fixed addresses and listed paths, through the same guard
  as Azure. Key files are refused. A server that stands for it (`CSX_GCP_SIMULATE`) can only be on
  this computer and gets no real token. Email addresses and long numbers are masked.
- Azure is read with `GET` only, on a fixed address and listed paths; redirects are not
  followed. The role of `azure connect template` holds only those read rights. No listed path
  returns a key or a secret. The subscription and the ids of people are kept only as keyed hashes.
- A server that stands for Azure (`CSX_AZURE_SIMULATE`) can only be on this computer, and gets no
  real token.

- All clouds together: a state file is read for the address, type and ID only; the account,
  subscription or project in an ID is compared as a keyed hash and not kept. A repair changes a
  copy of the code and nothing in a cloud. `check` lets the senders of a rule become fewer only
  when the text says, once and only, that the rule allows.

## Model tests (`eval all`)

- Only a model server on this computer is accepted (a loopback address). Nothing is downloaded.
  With `CSX_AI_ENABLED=false` no model is asked.
- Known forms of secrets are removed from every answer before it is saved. A form that the program
  does not know stays. The questions and their facts are made up.
- The result file carries a hash of itself. It notices an edit; it is not a signature, so a person
  who writes the hash again is not noticed.
- "Hidden questions only once" is a file in the repository. A person who deletes it can open them
  again; Git shows that.
- In the report and the sheet, text of a model stands as one line of code, so it loads no picture,
  makes no link and cannot fill in the sheet.

## The last attack (second day, Phase G)

[91 tries and their results](day2/ATTACKS.md): without sign-in, as each role, over projects, with
wrong files, with texts that give orders, at the same moment, and with parts that are down.
`test_G_10` runs them again. One hole was found and repaired (migration `0022`): with one of two
Administrators switched off, the other one could still leave, and nobody could then manage the
project. It was an attack by the same author as the code; nobody else has attacked the product.

## Packages

Checked on 2 January 2027: `pip-audit` for `requirements-api.lock` and `npm audit` for `web/` found no known problem. All versions of the API image are fixed with hashes. See [PACKAGES.md](PACKAGES.md).

## Known weak points

- A person with full rights on the database server can remove the newest audit events without a trace. The chain shows changed events and gaps, not a cut end.
- The API is meant for your computer. On the internet, put a server with TLS and its own limits in front of it. A request above 64 KB is read only after the token was checked. A smaller one, up to 64 KB, is read first. A webhook of GitHub (up to 1 MB) is read before its signature is checked.
- At most 64 requests are handled at once (`CSX_MAX_REQUESTS`), more get 503. One person with many tokens can use all of them.
- A message can arrive twice when the sender or the database stops between sending and saving. It has the same ID both times.
- The write-ahead log copies and a base backup hold the whole database, not encrypted.
- A backup file is not encrypted.
- The check judges what its rules know. "Pass" is no proof that a change is good for your company.

## Not yet verified / Out of scope

- Real AWS account scanning (`--aws` tested only with `moto` / fakes).
- Real Azure subscriptions: tested only with a local server that answers made-up data.
- Real Google Cloud projects: the same. No real sign-in of Google was run.
- Live production hosting, TLS termination, and live Supabase SSO end-to-end.
- Real AI model runs and adversarial red-teaming against live LLMs.
- Automated `terraform apply` (not built; see `docs/decisions/0002-apply.md`).
