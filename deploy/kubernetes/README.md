# Kubernetes

`base/` holds what runs in every stage: the API, the worker, the sender, the AI worker (0 copies,
so off), the step for the migration and the network rules. `overlays/test` and
`overlays/production` change only what differs. The files are JSON, which Kubernetes reads too.

```powershell
cloudspartanx stages diff test production   # what differs
cloudspartanx stages show production        # everything of one stage, without kubectl
kubectl apply -k deploy/kubernetes/overlays/test
```

Nothing here was applied to a cloud. Build the image from the `Dockerfile`, and set its name and
version with `images:` or `kubectl set image`.

## Secrets

The files only name them. Make them yourself, in the namespace `cloudspartanx`:

| Secret | Keys |
| --- | --- |
| `csx-db-migrate` | `CSX_MIGRATION_DATABASE_URL`, `CSX_DB_API_PASSWORD`, `CSX_DB_WORKER_PASSWORD`, and for the sender and the AI worker `CSX_DB_SENDER_PASSWORD`, `CSX_DB_AI_PASSWORD` |
| `csx-db-api`, `csx-db-worker`, `csx-db-sender`, `csx-db-ai` | `CSX_DATABASE_URL` with the role of that program |
| `csx-connections` (not needed) | one `CSX_CONNECTION_...` for each connection |

A stage `production` does not start until `overlays/production/settings.json` holds your own
addresses: the ones in it end in `.example`, which the programs refuse. Check before you apply:
`python -m cloudspartanx_api.admin check-config`.

The network rules allow: requests to the API on port 8000, names (DNS), the database on port 5432,
and HTTPS out for the API (sign-in keys) and the sender (messages). A database on another port
needs its own rule.
