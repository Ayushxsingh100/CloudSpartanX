# CloudSpartanX API Guide

The CloudSpartanX API wraps the deterministic Terraform check engine in a FastAPI service backed by PostgreSQL 17, row level security, API tokens, and a separate background worker.

- OpenAPI docs: `http://127.0.0.1:8000/docs`
- Health checks (no sign-in, no details): `GET /healthz`, `GET /readyz`
- All API endpoints live under `/v1`.

## Start locally with Docker Compose (PowerShell)

```powershell
# 1. Generate random local database passwords in .env (never commit .env)
py -3.12 tools/dev_env.py

# 2. Build and start PostgreSQL, migrations, API, and worker
docker compose -p csx-phase6 up --build -d --wait

# 3. Create the first local user and print its one-time csx_ API token
docker compose -p csx-phase6 run --rm migrate python -m cloudspartanx_api.admin create-user --name "local-admin"
```

The API listens only on `127.0.0.1:8000`. The worker runs on an internal Docker network with no internet access.

## Quick smoke test (PowerShell)

```powershell
$token = "csx_..."
$headers = @{ Authorization = "Bearer $token" }

Invoke-RestMethod http://127.0.0.1:8000/healthz
Invoke-RestMethod http://127.0.0.1:8000/v1/me -Headers $headers

$project = Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/v1/projects `
  -Headers $headers -ContentType "application/json" `
  -Body '{"name":"demo-project"}'

Invoke-RestMethod http://127.0.0.1:8000/v1/projects -Headers $headers
```

## Check the settings

`python -m cloudspartanx_api.admin check-config` reads the settings of all four programs and says
what is missing, wrong or dangerous. It never shows a value. Give `--program api` (or `worker`,
`sender`, `ai_worker`) to also check the database role of that program.

`CSX_ENVIRONMENT` is the stage: `dev` (normal), `test` or `production`. In `production` a program
with any finding does not start. There it refuses: a database on the same computer or without
`sslmode=require`, the owner of the database, a short or test password or key,
`CSX_SENDER_ALLOW_LOCAL`, no `CSX_PUBLIC_URL` (the `https://` address of the API), and origins that
are open, local or without TLS. The AI model and the trace collector may be on the same computer.

## Start a check

Send the old and the new `.tf` files. The answer comes from a background job.

```powershell
$old = @{ "main.tf" = (Get-Content -Raw .\old\main.tf) }
$new = @{ "main.tf" = (Get-Content -Raw .\new\main.tf) }
$body = @{ old_files = $old; new_files = $new } | ConvertTo-Json -Depth 4
$url = "http://127.0.0.1:8000/v1/projects/$($project.id)"

$job = Invoke-RestMethod -Method Post -Uri "$url/checks" -Headers $headers `
  -ContentType "application/json" -Body $body
Start-Sleep 5
(Invoke-RestMethod "$url/jobs/$($job.id)" -Headers $headers).result
```

The server sees only the files you send. If a `.tfvars` file sets a value, the check does not know it, so compare such a folder with `cloudspartanx check` on your computer instead.

After a failed job, `POST .../jobs/{id}/retry` needs the same two sets of files again, because they were deleted.

To try everything at once, run `py -3.12 tools/compose_smoke.py`. It adds one user and one project.

A check answers `NOT_CHECKED` for a change that no rule judges, also when the engine reads the
argument. See "Which changes may be a Pass" in [USER_GUIDE.md](USER_GUIDE.md).

## Guard rules

```powershell
$rule = @{ words = "No database may be public"; severity = "High" } | ConvertTo-Json
$saved = Invoke-RestMethod -Method Post -Uri "$url/guard/rules" -Headers $headers `
  -ContentType "application/json" -Body $rule
$saved.plain   # read this first: it is what the rule really checks

$hash = @{ policy_hash = $saved.policy_hash } | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri "$url/guard/rules/$($saved.id)/on" -Headers $headers `
  -ContentType "application/json" -Body $hash
```

From then on the rule runs on every snapshot that you upload, and what breaks it becomes a finding. Other calls: `POST .../guard/read` (only look), `GET .../guard/rules`, `PUT` and `DELETE .../guard/rules/{id}`, `POST .../off`, `GET .../try`, `GET .../replay`, `GET .../guard/conflicts`. An unclear sentence answers with `422` and a question.

## AI tasks and chat

| Request | Who | What |
|---|---|---|
| `GET /v1/projects/{id}/ai` | member | tasks, on or off, use of today, model |
| `PUT /v1/projects/{id}/ai/switch` `{task, on}` | owner | `task` is a task name or `*` |
| `POST /v1/projects/{id}/ai/tasks/{task}` | member | `finding_id`, `resource`, `rule_id`, `day`, `month`, `compare`, `timezone` as the task needs |
| `GET /v1/projects/{id}/ai/runs/{run_id}` | the asker | the text of the model, or why there is none |
| `POST /v1/projects/{id}/chat` `{question, talk_id?, timezone?}` | member | answer with sources |
| `GET`, `GET /{talk_id}`, `DELETE /{talk_id}` under `/chat` | the asker | own talks |

A read-only token gets the answer of the program, asks no model and deletes no talk. Requests with
no token at all have their own limit of 600 a minute for each address; wrong tokens stay at 60.

## Approvals

```powershell
$env:CSX_API_URL = "http://127.0.0.1:8000"
$env:CSX_API_TOKEN = $token

# The server checks the change. Only a Pass can wait for an approval.
cloudspartanx approval request --project <project> --old .\old --new .\new --resource aws_instance.web

# Another owner or approver looks at it and approves the version they saw
cloudspartanx approval show --project <project> --id <id>
cloudspartanx approval approve --project <project> --id <id> --version <first 12 letters> --reason "Needed for the sale"

# Right before use: yes only if exactly this code is approved and passes now
cloudspartanx approval verify --project <project> --id <id> --old .\old --new .\new

# After the merge. The next complete scan can make it Trusted.
cloudspartanx approval merged --project <project> --id <id>
cloudspartanx upload --project <project> --snapshot snap.json
```

The endpoints are `POST` and `GET .../fixes`, `GET .../fixes/{id}`, `POST .../fixes/{id}/decision`, `POST .../fixes/{id}/verify` and `POST .../fixes/{id}/merged`.

## Organisations, teams and invitations

| Request | Who |
| --- | --- |
| `POST`, `GET /v1/organisations`, `PATCH /v1/organisations/{id}` | a signed-in person; renaming: who made it |
| `POST`, `GET`, `DELETE /v1/organisations/{id}/teams[/{team}]` | who made the organisation |
| `PUT`, `DELETE .../teams/{team}/members/{user}`, `PUT .../teams/{team}/groups` | the same |
| `POST .../blocked` `{"user_id": ...}`, `DELETE .../blocked/{user}` | the same: switch a person off and on |
| `GET /v1/projects/{id}/teams`, `PUT .../teams/{team}` `{"role": "engineer"}` | reading: members; changing: Administrator |
| `POST /v1/projects/{id}/invitations` `{"role": "viewer"}`, `GET`, `DELETE .../{invitation}` | Administrator |
| `POST /v1/invitations/accept` `{"code": "inv_..."}` | the invited person |
| `POST /v1/me/sign-out-everywhere` | yourself; ends every token you have |

| Request | Who |
| --- | --- |
| `GET /v1/organisations/{id}/people` | who made or runs the organisation |
| `PUT`, `DELETE .../administrators/{user}`, `DELETE .../people/{user}` | the same; the last administrator stays |
| `PATCH .../teams/{team}` `{"name": ...}` | the same |
| `POST /v1/organisations/{id}/leave`, `POST /v1/projects/{id}/leave` | yourself |
| `PUT /v1/projects/{id}/ai/limits` | Administrator; never above the limits of the server |

A project keeps one Administrator who can act. Somebody who is switched off in the organisation
does not count. So the last other one cannot leave, be removed, take a lower role or delete the
account: the answer is `409` with `last_owner`.

The name of an organisation or a team must be readable: a blank name or one with hidden control
or direction characters is refused with `422`.

A job of a check holds `checked`: `{"status", "before_hash", "after_hash"}`. A fix can be
registered from it while the hashes are those of the change.

A ticket that may already exist is not made again: after an answer that was lost, the sender looks
for it and waits up to 10 minutes before it makes one.

## Environments, approval rules and decisions

- `PUT .../environments/{account_hash}` `{"environment": "development"}` (Administrator).
  `POST .../fixes` takes `account_hash`, `finding_id` and `environment`. Without a finding, only a
  person who may approve can name an account with weaker rules. Everything else is production.
- `GET .../approval-rules`, `PUT .../approval-rules/{environment}`
  `{"approvals": 2, "roles": ["owner"], "fresh_scan": true, "frozen": [{"days": ["sat", "sun"],
  "from": "00:00", "to": "00:00", "timezone": "Asia/Kolkata"}]}`. The same start and end mean the
  whole day.
- `POST .../fixes/{id}/changes` `{"version_hash", "comment"}`, `.../pass`
  `{"version_hash", "comment", "user_id"}`, `.../emergency` `{"version_hash", "reason"}`,
  `.../review`.
- `PUT .../auto-approval/{environment}` `{"enabled": true, "kinds": ["tags"], "daily_limit": 5}`
  and `PUT .../emergency` `{"enabled": true}` (Administrator). Both are off at first.
- A fix shows `environment`, `approvals`, `automatic`, `emergency` and `emergency_review`
  (`waiting`, `done`, `overdue`). `verify` answers no while approvals are missing by the rule of now.
- An emergency puts a `fix.emergency` message for the webhook, with the IDs of all Administrators.

## Tokens for programs

`POST /v1/projects/{id}/automation-tokens` `{"name": "ci", "days": 30}` (Administrator) shows the
token once. It belongs to that project, has the role `automation`, and cannot make tokens, change
members or approve.

## Sign in with OpenID Connect

Set `CSX_OIDC_PROVIDERS` to a JSON file and start the API again:

```json
[{"name": "company", "issuer": "https://id.example.test/realms/acme",
  "audience": "cloudspartanx-api",
  "jwks_url": "https://id.example.test/realms/acme/protocol/openid-connect/certs",
  "groups_claim": "groups"}]
```

Tokens must be signed with RS256 or ES256 and hold `iss`, `aud`, `sub`, `iat` and `exp`. A person
is known by the provider and `sub`, never by email. A group gives a team only when the team names
it (`PUT .../teams/{team}/groups`). A removed key can stay accepted for up to 5 minutes. A new key
is fetched at once, at most every 2 seconds. `deploy/keycloak/cloudspartanx-realm.json` is a
Keycloak realm with made-up people; GitHub signs in with it in every pull request.

## Connections to other tools

`POST /v1/projects/{id}/connections` (Administrator):

```json
{"kind": "jira", "name": "Operations",
 "settings": {"base_url": "https://acme.atlassian.net", "project_key": "OPS"},
 "min_severity": "High", "environments": ["production"], "news": [], "send_names": false}
```

| Kind | Settings | Value of the secret variable |
| --- | --- | --- |
| `slack` | none | the address of the Slack incoming webhook |
| `webhook`, `siem` | `url` | a signing key of 32 letters or more |
| `jira` | `base_url`, `project_key`, `issue_type` | `email:api-token` |
| `github_issues` | `repository`, `api_url` | a token that may write issues |
| `github_events` | `repository` | the webhook secret typed in GitHub |
| `findings_import` | none | none |

The answer names the variable, `CSX_CONNECTION_<ID>`. Put it into the environment of the sender
only, for example a line in `connections.env` (never commit that file), and start the sender:
`docker compose --profile webhook up -d`. Its state is `needs_secret`, `not_tested`, `works`,
`broken` or `paused`. An address cannot change later: make a new connection.

`GET`, `PATCH`, `DELETE .../connections/{cid}`, `POST .../test`, `.../pause`, `.../resume`,
`GET .../deliveries`, `POST .../deliveries/{did}/resend` (only a failed one).

`news` is a list of `problem.new`, `problem.solved`, `problem.returned`, `finding.serious`,
`guard_rule.broken`, `drift.found`, `fix.waiting`, `fix.approved`, `fix.rejected`,
`fix.emergency`, `audit`. An empty list means all. Jira and GitHub Issues get only the three
`problem.` kinds; `audit` goes only to a SIEM.

A webhook and a SIEM check `X-CSX-Signature` as in "Messages to a webhook". A SIEM gets JSON lines;
`id` stays the same when a line comes twice, and `mark` grows.

**Events of GitHub:** in the repository set the webhook address
`https://<your server>/v1/hooks/github/{connection_id}`, content type JSON, events "Pushes" and
"Pull requests". A merged pull request whose address is the `pr_url` of a fix marks the fix as
merged. A push to the main branch leaves a wish at `GET /v1/projects/{id}/scan-wishes`. A request
without a signature is answered `401`. Every signed one is answered `202`, also a wrong one.

**Findings of other tools:** `POST .../connections/{cid}/findings`
`{"document": <SARIF 2.1.0 or Security Hub JSON>, "complete": false}` (8 MB, 10000 findings), and
`GET /v1/projects/{id}/external-findings`.

## Website with your own data

The project pages of the website read the API that runs on your computer.

```powershell
# 1. In the main folder: start the API and get a token (see the top of this page)

# 2. If you have no scan yet: make a project with an example from a simulated AWS account
$env:CSX_API_URL = "http://127.0.0.1:8000"
$env:CSX_API_TOKEN = $token
python tools/example_project.py

# 3. Start the website, open http://localhost:3000/dashboard and type the token there
cd web
npm ci
$env:NEXT_PUBLIC_API_URL = "http://127.0.0.1:8000"
npm run dev
```

The API answers a website only if its address is in `CSX_CORS_ORIGINS`. Empty means `http://localhost:3000`. The page forgets a typed token when you reload it.

Without `NEXT_PUBLIC_API_URL` the pages show `web/data/example-api.json`. These are real answers of the API, saved with `python tools/example_project.py --record web/data/example-api.json`. Save them again after a change of the API.

## Routes for the website

All take a token. A project of somebody else answers `404`.

| Route (under `/v1/projects/{id}`) | Who | What |
|---|---|---|
| `GET /money`, `GET /money/why?from&to&against&until`, `GET /money/whatif?hours` | every role | The same numbers as the command `money`; an unknown price is `null` |
| `PUT /money/settings` | owner | `{"budget_usd", "timezone"}` |
| `GET /guardian`, `POST /architect` | every role | Checks, habits, three points; a setup with cost and Terraform text. `checks` is the table: for each check `aws`, `azure`, `gcp` true or false |
| `GET /resource?key`, `GET /findings/{fid}/page`, `GET /fixes/{xid}/page` | every role | One thing with its history. The audit chain is checked for roles that may read it |
| `GET /search?q` | every role | Resources, findings, rules, fixes |
| `GET/PUT /dashboard` | every role, not a read-only token to save | Your tiles |
| `GET/POST /notes`, `PATCH/DELETE /notes/{nid}` | every role; only the writer changes | Notes with history |
| `GET /reports/month`, `GET /reports` | every role | A month; the planned reports |
| `POST /report-plans`, `DELETE /report-plans/{pid}` | roles that may upload | `{"every": "weekly" or "monthly", "timezone"}` |

All clouds: findings carry `cloud` and `title`, and `GET /findings?cloud=aws|azure|gcp` filters
them. A guard rule says its `clouds` and has a result for each. The totals of `GET /money` have
a part `clouds` with `at_least` for each cloud.

`GET /v1/messages` and `POST /v1/messages/read` `{"ids", "read"}` give the news of your projects.
A token of one project sees only that project.

## Snapshots of Azure

`POST /v1/projects/{id}/snapshots` takes a file of `scan --azure`. It has `"cloud": "azure"` and
`"region": "all"`, and its keys begin with `azure:`. A file without `cloud` counts as AWS, as
before. Lists of snapshots and accounts name the `cloud`. A key may now be 900 characters long. A
file whose resources cannot be judged is refused with 400. The rules of a project are about AWS and
do not run on an Azure file.

## Snapshots of Google Cloud

A file of `scan --gcp` is taken the same way. It has `"cloud": "gcp"`, `"region": "all"`, and its
keys begin with `gcp:`. A read in `coverage` may be `off`, when the service is not switched on, and
a zone or region has its own entry such as `compute:instances/europe-west1-b`.

## Status, incidents and data

| Route (under `/v1`) | Who | What |
|---|---|---|
| `GET /projects/{id}/status` | every role | Parts, data freshness, open alerts |
| `GET /projects/{id}/incidents`, `GET .../incidents/{iid}` | roles that may read the audit | Incidents with their line of time |
| `POST .../incidents/{iid}/state` | owner | `{"state", "result", "note"}`; `solved` needs a result |
| `POST .../incidents/{iid}/actions` | owner | `{"action", "target", "confirm"}`; `confirm` repeats the action |
| `GET/PUT /projects/{id}/retention`, `POST .../retention/run` | owner to change | `{"days": {"snapshots": 90}}`, `{"trial": true}` |
| `GET /organisations/{oid}/export` | owner of the organisation | ZIP with one JSON-lines file for each table and `SHA256SUMS` |
| `DELETE /organisations/{oid}` | owner of the organisation | `{"name": "<its name>"}` |

Actions: `end_tokens` (target: person), `pause_connection` and `resume_connection` (target:
connection), `ai_off`, `ai_on`, `stop_approvals`, `allow_approvals`.

Retention kinds: `snapshots`, `runs`, `jobs`, `chat`, `ai`, `messages`, `audit` (at least 365).
The program never removes audit events or findings. While an incident is open nothing is removed.

## Numbers, traces and dashboards

All are off at first.

| Setting | What |
|---|---|
| `CSX_METRICS_PORT` | Each program (API, worker, sender, AI worker) gives its numbers at `/metrics` on this port |
| `CSX_METRICS_ADDRESS` | Where it listens. Without it `127.0.0.1`. Never a public address |
| `CSX_OTLP_ENDPOINT` | An OpenTelemetry collector, for example `http://127.0.0.1:4318` |

Prometheus and Grafana with seven dashboards and the alert rules (PowerShell, after the steps of
"Start locally with Docker Compose"):

```powershell
$env:CSX_METRICS_PORT = "9100"
$env:CSX_METRICS_ADDRESS = "0.0.0.0"   # inside the internal network of Compose only
$env:CSX_GRAFANA_PASSWORD = "<choose one>"
$env:CSX_AI_MODEL = "<a model, or any word if no AI is used>"
docker compose -p csx-phase6 --profile monitoring up -d --wait
# Prometheus: http://127.0.0.1:9090   Grafana: http://127.0.0.1:3001 (user admin)
```

Send a request with the header `X-Request-Id` to follow it: the same ID is in the log lines of the
API, the worker, the sender and the AI worker.

## Load and limits

| Setting | What | Without it |
|---|---|---|
| `CSX_MAX_REQUESTS` | Requests handled at once; more get 503 `busy` with `Retry-After` | 64 |
| `CSX_DB_POOL_SIZE` | Connections the API keeps to the database | 10 |
| `CSX_DB_POOL_WAIT` | Seconds a request waits for a connection before 503 | 5 |
| `CSX_JOB_LEASE_SECONDS` | After this long without a sign of its worker, a job is taken again | 60 |
| `CSX_AI_LEASE_SECONDS` | The same for an AI request | time limit of the model + 30 |

`/healthz` and `/readyz` are always answered. A request above 64 KB is read only after the token
was checked. `python tools/sbom.py write` makes the list of all parts in `docs/sbom/`.

## Messages to a webhook

Off by default. Set `CSX_WEBHOOK_URL` in `.env` and start it with `docker compose -p csx-phase6 --profile webhook up -d`. An `.env` file from before this version also needs `CSX_DB_SENDER_PASSWORD` and `CSX_WEBHOOK_SECRET`, each a long random text.

Events: `finding.serious`, `guard_rule.broken`, `drift.found`, `fix.waiting`, `fix.approved`, `fix.rejected`. Check the signature before you trust a message:

```python
import hashlib, hmac, time

def is_real(secret: bytes, headers, body: bytes) -> bool:
    stamp, event = headers["X-CSX-Timestamp"], headers["X-CSX-Event-Id"]
    good = hmac.new(secret, f"{stamp}.{event}.".encode() + body, hashlib.sha256).hexdigest()
    fresh = abs(time.time() - int(stamp)) < 300
    return fresh and hmac.compare_digest(headers["X-CSX-Signature"], "sha256=" + good)
```

A message can arrive twice, so remember the event IDs that you have seen.

## Commands for the operator

All take `--trial` (say it, change nothing) and add an event to the audit. The database address is
`CSX_MIGRATION_DATABASE_URL` or `--database-url`, as the owner of the database.

| Command (`python -m cloudspartanx_api.admin ...`) | What it does |
| --- | --- |
| `backup FILE`, `restore FILE` | Save the database into a new file; put it into an empty database. Needs `pg_dump` of your server's version (`CSX_PG_BIN`). |
| `new-db-password --role api --env-file FILE` | A new password for one program, written into the file. |
| `new-keys --env-file FILE [--connection ID] [--finish]` | A new signing key, in two steps. |
| `end-sessions [--user ID]` | End the sessions and tokens of one person, or of everyone. |
| `stop-messages [--start]` | Hold all outgoing messages, and let them go again. |
| `check-audit`, `check-config`, `migrate` | Check the audit chains; check the settings; update the database. |

While a key changes, the settings hold the old one and `..._NEXT`. A message that goes out has
`X-CSX-Signature` (old key) and `X-CSX-Signature-Next` (new key), and a message that comes in from
GitHub may be signed with either. Give the other side the new key, then run `--finish`.

## Stop

```powershell
docker compose -p csx-phase6 down
```

To delete all data too, add `-v`.

## Security notes

- Uploaded runs are stored with `source: "uploaded"`, `status: "claim"` and the sent status in `reported_status`; server-executed checks are stored with `source: "server_check"`.
- Terraform files submitted to `POST /v1/projects/{id}/checks` are stored only until the job ends (at most 1 hour), then deleted.
- Errors return `application/problem+json` with a stable `code` and `request_id` — never SQL, paths, tracebacks, or request bodies.
- Runtime roles (`csx_api`, `csx_worker`) own nothing, cannot bypass RLS, and cannot update or delete `audit_events`.

## Backup and restore

```powershell
# Save the whole database in one file
python tools/backup.py save csx-backup.dump

# A new start from the file, on this or on another computer
docker compose -p csx-phase6 up -d --wait db
python tools/backup.py restore csx-backup.dump
docker compose -p csx-phase6 up -d --wait

# Was an audit event changed or removed?
docker compose -p csx-phase6 run --rm migrate python -m cloudspartanx_api.admin check-audit
```

The file holds names, findings and the hashes of tokens, so keep it private. `restore` works only on an empty database and never writes over data. API tokens keep working after a restore, until they end. GitHub tries a backup and a restore in every pull request.

A request may have 1 MB. Only a snapshot may be larger, up to 8 MB.

## The model tests

Phase F of the second day added no route. The model tests are commands only; see the user guide.

<!-- routes: made by tools/api_docs.py, do not edit by hand -->

## Every route, with an example

`$name` stands for a value from an earlier answer. `as` is who sends it; nobody means
without a token. The whole examples are in [openapi.json](openapi.json).

- `GET /healthz` — as nobody, answers 200
- `GET /readyz` — as nobody, answers 200
- `POST /v1/hooks/github/{connection_id}` — as nobody, answers 202, body `{"action": "closed"}`
- `POST /v1/invitations/accept` — as newcomer, answers 200, body `{"code": "$invitation_code"}`
- `DELETE /v1/me` — as gone, answers 204
- `GET /v1/me` — as owner, answers 200
- `POST /v1/me/sign-out-everywhere` — as leaving, answers 200
- `GET /v1/messages` — as approver, answers 200
- `POST /v1/messages/read` — as approver, answers 200, body `{"ids": ["$message_id"]}`
- `GET /v1/organisations` — as owner, answers 200
- `POST /v1/organisations` — as owner, answers 201, body `{"name": "Acme Two"}`
- `DELETE /v1/organisations/{organisation_id}` — as owner, answers 204, body `{"name": "Acme Two"}`
- `PATCH /v1/organisations/{organisation_id}` — as owner, answers 200, body `{"name": "Acme"}`
- `DELETE /v1/organisations/{organisation_id}/administrators/{user_id}` — as owner, answers 204
- `PUT /v1/organisations/{organisation_id}/administrators/{user_id}` — as owner, answers 200
- `POST /v1/organisations/{organisation_id}/blocked` — as owner, answers 201, body `{"user_id": "$stranger_id"}`
- `DELETE /v1/organisations/{organisation_id}/blocked/{user_id}` — as owner, answers 204
- `GET /v1/organisations/{organisation_id}/export` — as owner, answers 200
- `POST /v1/organisations/{organisation_id}/leave` — as newcomer, answers 204
- `GET /v1/organisations/{organisation_id}/people` — as owner, answers 200
- `DELETE /v1/organisations/{organisation_id}/people/{user_id}` — as owner, answers 204
- `GET /v1/organisations/{organisation_id}/teams` — as owner, answers 200
- `POST /v1/organisations/{organisation_id}/teams` — as owner, answers 201, body `{"name": "Operations"}`
- `DELETE /v1/organisations/{organisation_id}/teams/{team_id}` — as owner, answers 204
- `PATCH /v1/organisations/{organisation_id}/teams/{team_id}` — as owner, answers 200, body `{"name": "Platform"}`
- `PUT /v1/organisations/{organisation_id}/teams/{team_id}/groups` — as owner, answers 200, body `{"provider": "company-login", "groups": ["ops"]}`
- `DELETE /v1/organisations/{organisation_id}/teams/{team_id}/members/{user_id}` — as owner, answers 204
- `PUT /v1/organisations/{organisation_id}/teams/{team_id}/members/{user_id}` — as owner, answers 200
- `GET /v1/projects` — as owner, answers 200
- `POST /v1/projects` — as owner, answers 201, body `{"name": "shop"}`
- `DELETE /v1/projects/{project_id}` — as owner, answers 204
- `GET /v1/projects/{project_id}` — as owner, answers 200
- `PATCH /v1/projects/{project_id}` — as owner, answers 200, body `{"name": "web shop"}`
- `GET /v1/projects/{project_id}/accounts` — as owner, answers 200
- `GET /v1/projects/{project_id}/ai` — as owner, answers 200
- `PUT /v1/projects/{project_id}/ai/limits` — as owner, answers 200, body `{"task": "*", "requests_per_day": 100}`
- `GET /v1/projects/{project_id}/ai/runs/{run_id}` — as owner, answers 200
- `PUT /v1/projects/{project_id}/ai/switch` — as owner, answers 200, body `{"task": "*", "on": true}`
- `POST /v1/projects/{project_id}/ai/tasks/{task_name}` — as owner, answers 200, body `{"finding_id": "$finding_id"}`
- `GET /v1/projects/{project_id}/approval-rules` — as owner, answers 200
- `PUT /v1/projects/{project_id}/approval-rules/{environment}` — as owner, answers 200, body `{"approvals": 1, "roles": ["owner", "approver"], "fresh_scan": false}`
- `POST /v1/projects/{project_id}/architect` — as owner, answers 200, body `{"request": "a small web shop with a database", "budget_usd": "50"}`
- `GET /v1/projects/{project_id}/audit` — as owner, answers 200, query `limit=20`
- `PUT /v1/projects/{project_id}/auto-approval/{environment}` — as owner, answers 200, body `{"enabled": false, "kinds": ["tags"], "daily_limit": 1}`
- `GET /v1/projects/{project_id}/automation-tokens` — as owner, answers 200
- `POST /v1/projects/{project_id}/automation-tokens` — as owner, answers 201, body `{"name": "ci", "days": 30}`
- `DELETE /v1/projects/{project_id}/automation-tokens/{token_id}` — as owner, answers 204
- `GET /v1/projects/{project_id}/chat` — as owner, answers 200
- `POST /v1/projects/{project_id}/chat` — as owner, answers 200, body `{"question": "how many high findings are there"}`
- `DELETE /v1/projects/{project_id}/chat/{talk_id}` — as owner, answers 204
- `GET /v1/projects/{project_id}/chat/{talk_id}` — as owner, answers 200
- `POST /v1/projects/{project_id}/checks` — as owner, answers 202, body `{"old_files": {"main.tf": "resource \"aws_vpc\" \"a\" {\n  cidr_block = \"10.0.0.0/16\"\n}\n"}, "new_files": {"main.tf": "resource \"aws_vpc\" \"a\" {\n  cidr_block = \"10.0.0.0/16\"\n}\n# note 0\n"}}`
- `GET /v1/projects/{project_id}/connections` — as owner, answers 200
- `POST /v1/projects/{project_id}/connections` — as owner, answers 201, body `{"kind": "slack", "name": "team channel"}`
- `DELETE /v1/projects/{project_id}/connections/{connection_id}` — as owner, answers 204
- `PATCH /v1/projects/{project_id}/connections/{connection_id}` — as owner, answers 200, body `{"name": "ops channel"}`
- `GET /v1/projects/{project_id}/connections/{connection_id}/deliveries` — as owner, answers 200
- `POST /v1/projects/{project_id}/connections/{connection_id}/deliveries/{delivery_id}/resend` — as owner, answers 200
- `POST /v1/projects/{project_id}/connections/{connection_id}/findings` — as owner, answers 200, body `{"document": {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "other-scanner", "rules": []}}, "results": [{"ruleId": "R1", "level": "error", "message": {"text": "Open port"}, "locations": [{"physicalLocation": {"artifactLocation": ...`
- `POST /v1/projects/{project_id}/connections/{connection_id}/pause` — as owner, answers 200
- `POST /v1/projects/{project_id}/connections/{connection_id}/resume` — as owner, answers 200
- `POST /v1/projects/{project_id}/connections/{connection_id}/test` — as owner, answers 202
- `GET /v1/projects/{project_id}/dashboard` — as owner, answers 200
- `PUT /v1/projects/{project_id}/dashboard` — as owner, answers 200, body `{"tiles": ["severity", "scans"]}`
- `PUT /v1/projects/{project_id}/emergency` — as owner, answers 200, body `{"enabled": true}`
- `GET /v1/projects/{project_id}/environments` — as owner, answers 200
- `PUT /v1/projects/{project_id}/environments/{account_hash}` — as owner, answers 200, body `{"environment": "test"}`
- `GET /v1/projects/{project_id}/external-findings` — as owner, answers 200
- `GET /v1/projects/{project_id}/findings` — as owner, answers 200, query `state=open`
- `GET /v1/projects/{project_id}/findings/{finding_id}` — as owner, answers 200
- `POST /v1/projects/{project_id}/findings/{finding_id}/acknowledge` — as owner, answers 200
- `GET /v1/projects/{project_id}/findings/{finding_id}/page` — as owner, answers 200
- `DELETE /v1/projects/{project_id}/findings/{finding_id}/suppress` — as owner, answers 204
- `POST /v1/projects/{project_id}/findings/{finding_id}/suppress` — as owner, answers 200, body `{"reason": "test server", "expires_at": "2027-03-01T00:00:00Z"}`
- `GET /v1/projects/{project_id}/fixes` — as owner, answers 200
- `POST /v1/projects/{project_id}/fixes` — as owner, answers 201, body `{"job_id": "$fix_job", "before_hash": "05b498a515ebc963ead431d153bbf74656b47b855c044206db2c81e0696d7d1a", "after_hash": "3673138d462de726c4a278e0dce63f4495169f845941f21ac97d4f87b5437146", "resource": "aws_vpc.fix", "change_kind": "note", "a ...`
- `GET /v1/projects/{project_id}/fixes/{fix_id}` — as owner, answers 200
- `POST /v1/projects/{project_id}/fixes/{fix_id}/changes` — as second, answers 200, body `{"version_hash": "$second_fix_version", "comment": "Add a tag."}`
- `POST /v1/projects/{project_id}/fixes/{fix_id}/decision` — as approver, answers 200, body `{"version_hash": "$fix_version", "decision": "approved", "reason": "Looks right."}`
- `POST /v1/projects/{project_id}/fixes/{fix_id}/emergency` — as approver, answers 200, body `{"version_hash": "$urgent_fix_version", "reason": "The login service is down for every customer."}`
- `POST /v1/projects/{project_id}/fixes/{fix_id}/merged` — as owner, answers 200
- `GET /v1/projects/{project_id}/fixes/{fix_id}/page` — as owner, answers 200
- `POST /v1/projects/{project_id}/fixes/{fix_id}/pass` — as approver, answers 200, body `{"version_hash": "$second_fix_version", "comment": "Please look.", "user_id": "$second_id"}`
- `POST /v1/projects/{project_id}/fixes/{fix_id}/review` — as owner, answers 200
- `POST /v1/projects/{project_id}/fixes/{fix_id}/verify` — as owner, answers 200, body `{"before_hash": "05b498a515ebc963ead431d153bbf74656b47b855c044206db2c81e0696d7d1a", "after_hash": "3673138d462de726c4a278e0dce63f4495169f845941f21ac97d4f87b5437146"}`
- `GET /v1/projects/{project_id}/graph` — as owner, answers 200, query `snapshot_id=$snapshot_id&resource=aws:a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1:us-east-1:ec2:vpc:vpc-1`
- `GET /v1/projects/{project_id}/guard/conflicts` — as owner, answers 200
- `POST /v1/projects/{project_id}/guard/read` — as owner, answers 200, body `{"words": "No security group open to the internet"}`
- `GET /v1/projects/{project_id}/guard/rules` — as owner, answers 200
- `POST /v1/projects/{project_id}/guard/rules` — as owner, answers 201, body `{"words": "Databases must not be public"}`
- `DELETE /v1/projects/{project_id}/guard/rules/{rule_id}` — as owner, answers 204
- `GET /v1/projects/{project_id}/guard/rules/{rule_id}` — as owner, answers 200
- `PUT /v1/projects/{project_id}/guard/rules/{rule_id}` — as owner, answers 200, body `{"words": "Databases must not be public", "severity": "Critical"}`
- `POST /v1/projects/{project_id}/guard/rules/{rule_id}/off` — as owner, answers 200
- `POST /v1/projects/{project_id}/guard/rules/{rule_id}/on` — as owner, answers 200, body `{"policy_hash": "$policy_hash"}`
- `GET /v1/projects/{project_id}/guard/rules/{rule_id}/replay` — as owner, answers 200, query `limit=5`
- `GET /v1/projects/{project_id}/guard/rules/{rule_id}/try` — as owner, answers 200
- `GET /v1/projects/{project_id}/guardian` — as owner, answers 200
- `GET /v1/projects/{project_id}/impact` — as owner, answers 200, query `snapshot_id=$snapshot_id&resource=aws:a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1:us-east-1:ec2:vpc:vpc-1`
- `GET /v1/projects/{project_id}/incidents` — as owner, answers 200
- `GET /v1/projects/{project_id}/incidents/{incident_id}` — as owner, answers 200
- `POST /v1/projects/{project_id}/incidents/{incident_id}/actions` — as owner, answers 200, body `{"action": "ai_off", "confirm": "ai_off"}`
- `POST /v1/projects/{project_id}/incidents/{incident_id}/state` — as owner, answers 200, body `{"state": "contained", "note": "We look at it."}`
- `GET /v1/projects/{project_id}/invitations` — as owner, answers 200
- `POST /v1/projects/{project_id}/invitations` — as owner, answers 201, body `{"role": "viewer"}`
- `DELETE /v1/projects/{project_id}/invitations/{invitation_id}` — as owner, answers 204
- `GET /v1/projects/{project_id}/jobs` — as owner, answers 200
- `GET /v1/projects/{project_id}/jobs/{job_id}` — as owner, answers 200
- `POST /v1/projects/{project_id}/jobs/{job_id}/cancel` — as owner, answers 200
- `POST /v1/projects/{project_id}/jobs/{job_id}/retry` — as owner, answers 200, body `{"old_files": {"main.tf": "resource \"aws_vpc\" \"a\" {\n  cidr_block = \"10.0.0.0/16\"\n}\n"}, "new_files": {"main.tf": "resource \"aws_vpc\" \"a\" {\n  cidr_block = \"10.0.0.0/16\"\n}\n# note 0\n"}}`
- `POST /v1/projects/{project_id}/leave` — as second, answers 204
- `GET /v1/projects/{project_id}/members` — as owner, answers 200
- `DELETE /v1/projects/{project_id}/members/{member_user_id}` — as owner, answers 204
- `PUT /v1/projects/{project_id}/members/{member_user_id}` — as owner, answers 200, body `{"user_id": "$approver_id", "role": "approver"}`
- `GET /v1/projects/{project_id}/money` — as owner, answers 200
- `PUT /v1/projects/{project_id}/money/settings` — as owner, answers 200, body `{"budget_usd": "100.00", "timezone": "Europe/Berlin"}`
- `GET /v1/projects/{project_id}/money/whatif` — as owner, answers 200, query `hours=12`
- `GET /v1/projects/{project_id}/money/why` — as owner, answers 200, query `from=2026-12-02&to=2026-12-02&against=2026-12-01&until=2026-12-01`
- `GET /v1/projects/{project_id}/notes` — as owner, answers 200, query `kind=finding&subject=$finding_id`
- `POST /v1/projects/{project_id}/notes` — as owner, answers 201, body `{"kind": "finding", "subject": "$finding_id", "text": "Ask the web team."}`
- `DELETE /v1/projects/{project_id}/notes/{note_id}` — as owner, answers 200
- `PATCH /v1/projects/{project_id}/notes/{note_id}` — as owner, answers 200, body `{"text": "The web team knows."}`
- `POST /v1/projects/{project_id}/report-plans` — as owner, answers 201, body `{"every": "weekly", "timezone": "UTC"}`
- `DELETE /v1/projects/{project_id}/report-plans/{plan_id}` — as owner, answers 204
- `GET /v1/projects/{project_id}/reports` — as owner, answers 200
- `GET /v1/projects/{project_id}/reports/month` — as owner, answers 200, query `month=2026-12&timezone=UTC`
- `GET /v1/projects/{project_id}/resource` — as owner, answers 200, query `key=aws:a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1:us-east-1:ec2:vpc:vpc-1`
- `GET /v1/projects/{project_id}/resources` — as owner, answers 200, query `service=ec2`
- `GET /v1/projects/{project_id}/retention` — as owner, answers 200
- `PUT /v1/projects/{project_id}/retention` — as owner, answers 200, body `{"days": {}}`
- `POST /v1/projects/{project_id}/retention/run` — as owner, answers 200, body `{"trial": true}`
- `GET /v1/projects/{project_id}/runs` — as owner, answers 200
- `POST /v1/projects/{project_id}/runs` — as owner, answers 201, body `{"schema": "cloudspartanx-run-1", "created_at": "2026-12-01T09:00:00Z", "simulated_aws": true, "status": "needs_person", "model": "scripted", "model_notice": "scripted model, not a real AI", "finding": {"address": "aws_security_group_rule.s ...`
- `DELETE /v1/projects/{project_id}/runs/{run_id}` — as owner, answers 204
- `GET /v1/projects/{project_id}/runs/{run_id}` — as owner, answers 200
- `GET /v1/projects/{project_id}/scan-wishes` — as owner, answers 200
- `GET /v1/projects/{project_id}/search` — as owner, answers 200, query `q=vpc`
- `GET /v1/projects/{project_id}/snapshots` — as owner, answers 200
- `POST /v1/projects/{project_id}/snapshots` — as owner, answers 201, body `{"schema": "cloudspartanx-snapshot-1", "captured_at": "2026-12-01T08:00:00Z", "account_hash": "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1", "account_last4": "0000", "region": "us-east-1", "coverage": {"ec2:vpcs": "comp ...`
- `GET /v1/projects/{project_id}/snapshots/compare` — as owner, answers 200, query `old=$first_snapshot_id&new=$snapshot_id`
- `GET /v1/projects/{project_id}/snapshots/{snapshot_id}` — as owner, answers 200
- `GET /v1/projects/{project_id}/status` — as owner, answers 200
- `GET /v1/projects/{project_id}/teams` — as owner, answers 200
- `DELETE /v1/projects/{project_id}/teams/{team_id}` — as owner, answers 204
- `PUT /v1/projects/{project_id}/teams/{team_id}` — as owner, answers 200, body `{"role": "viewer"}`
- `GET /v1/tokens` — as owner, answers 200
- `POST /v1/tokens` — as owner, answers 201, body `{"label": "laptop", "days": 30}`
- `DELETE /v1/tokens/{token_id}` — as owner, answers 204

<!-- routes: end -->
