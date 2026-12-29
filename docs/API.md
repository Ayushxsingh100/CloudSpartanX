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
