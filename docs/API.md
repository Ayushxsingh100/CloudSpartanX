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
docker compose -p csx-phase6 up --build -d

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

## Stop

```powershell
docker compose -p csx-phase6 down
```

## Security notes

- Uploaded runs are stored with `source: "uploaded"` and `reported_status` as a claim; server-executed checks are stored with `source: "server_check"`.
- Terraform files submitted to `POST /v1/projects/{id}/checks` are stored only until the job ends (at most 1 hour), then deleted.
- Errors return `application/problem+json` with a stable `code` and `request_id` — never SQL, paths, tracebacks, or request bodies.
- Runtime roles (`csx_api`, `csx_worker`) own nothing, cannot bypass RLS, and cannot update or delete `audit_events`.
