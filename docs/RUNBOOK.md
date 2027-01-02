# Runbook

What to do when the product has to be started, changed or saved. It is written for Kubernetes
(`deploy/kubernetes`). Nothing here was tried on a real cloud: the commands run in a trial mode in
the tests, and the `kubectl` ones against a `kind` cluster on GitHub.

Set these once, for the commands below:

| Name | What it is |
| --- | --- |
| `CSX_MIGRATION_DATABASE_URL` | the address of the database, as its owner |
| `SECRETS` | a folder outside the repository with one file of settings for each program |
| `ENV_FILE` | the settings file with the database passwords and the webhook key |
| `CONNECTIONS_FILE` | the settings file with the keys of the connections |
| `BACKUP` | the file of a backup |
| `NEW_DATABASE_URL` | the address of a new, empty database, as its owner |
| `PERSON_ID`, `CONNECTION_ID` | the id of a person, or of a connection |
| `CSX_PG_BIN` | only if needed: the folder of `pg_dump` of your server's version |

Every `admin` command that changes something also takes `--trial`: it says what it would do and
changes nothing. `admin` is short for `python -m cloudspartanx_api.admin`.

## First start

Make the database, then the namespace and the secrets
(which keys each one holds is in [the Kubernetes notes](../deploy/kubernetes/README.md)).

```sh
kubectl apply -f deploy/kubernetes/base/namespace.json
kubectl -n cloudspartanx create secret generic csx-db-migrate --from-env-file="$SECRETS/migrate.env"
kubectl -n cloudspartanx create secret generic csx-db-api --from-env-file="$SECRETS/api.env"
kubectl -n cloudspartanx create secret generic csx-db-worker --from-env-file="$SECRETS/worker.env"
python -m cloudspartanx_api.admin check-config --program api
cloudspartanx stages show production
kubectl apply -k deploy/kubernetes/overlays/production
kubectl -n cloudspartanx wait --for=condition=complete job/cloudspartanx-migrate --timeout=300s
kubectl -n cloudspartanx rollout status deployment/cloudspartanx-api --timeout=300s
python -m cloudspartanx_api.admin create-user --name "First operator"
```

Good when: the rollout says it is rolled out, and `create-user` printed a token.

## Update

Save first. The old and the new version then run together: the new database also works for the old
one (a check in CI refuses a migration that would end this).

```sh
cloudspartanx stages diff test production
python -m cloudspartanx_api.admin backup "$BACKUP"
python -m cloudspartanx_api.admin migrate
kubectl apply -k deploy/kubernetes/overlays/production
kubectl -n cloudspartanx rollout status deployment/cloudspartanx-api --timeout=300s
kubectl -n cloudspartanx rollout status deployment/cloudspartanx-worker --timeout=300s
```

## Going back

Run the image of the version before again. **Do not take the database back**: it works for both
versions, and going back would lose what was written since.

```sh
kubectl -n cloudspartanx rollout undo deployment/cloudspartanx-api
kubectl -n cloudspartanx rollout undo deployment/cloudspartanx-worker
kubectl -n cloudspartanx rollout undo deployment/cloudspartanx-sender
```

A sender of a version from before this runbook does not know `stop-messages`. While one runs,
stop messages by scaling the sender to no copies.

## Lost database

Make a new, empty database. What was written after the last backup is lost: say so to the users.

```sh
python -m cloudspartanx_api.admin restore "$BACKUP" --database-url "$NEW_DATABASE_URL"
python -m cloudspartanx_api.admin migrate
python -m cloudspartanx_api.admin check-audit --database-url "$NEW_DATABASE_URL"
kubectl -n cloudspartanx rollout restart deployment/cloudspartanx-api
kubectl -n cloudspartanx rollout restart deployment/cloudspartanx-worker
```

Put the new address into the secrets before the restart. If the platform uses the Terraform code
on AWS, a backup of the database service can also go back to a chosen minute.

## Full disk

The database stops taking writes. Stop what writes and what sends, make room, then go on.

```sh
python -m cloudspartanx_api.admin stop-messages
kubectl -n cloudspartanx scale deployment/cloudspartanx-worker --replicas=0
kubectl -n cloudspartanx logs deployment/cloudspartanx-api --tail=50
```

Make the disk larger (with the Terraform code: `max_allocated_storage`). Old data goes away by the
retention rules of each project on the website. Never delete rows or files of the database by
hand. Then:

```sh
kubectl -n cloudspartanx scale deployment/cloudspartanx-worker --replicas=2
python -m cloudspartanx_api.admin stop-messages --start
```

## Leaked token

End the sessions of the person. If you do not know whose token it is, leave `--user` out, which
ends everyone's.

```sh
python -m cloudspartanx_api.admin end-sessions --user "$PERSON_ID"
python -m cloudspartanx_api.admin end-sessions
```

If a database password or a signing key may have leaked too:

```sh
python -m cloudspartanx_api.admin new-db-password --role api --env-file "$ENV_FILE"
python -m cloudspartanx_api.admin new-keys --env-file "$ENV_FILE"
python -m cloudspartanx_api.admin new-keys --connection "$CONNECTION_ID" --env-file "$CONNECTIONS_FILE"
kubectl -n cloudspartanx rollout restart deployment/cloudspartanx-sender
```

Give the other side the new key, then make it the only one with the same `new-keys` command and
`--finish`. Take a new password or key into the secrets of the cluster.

## Broken chain

`check-audit` says an audit chain is broken: an event was changed or removed. **Do not repair it.**
Keep the database as it is, as evidence.

```sh
python -m cloudspartanx_api.admin check-audit
python -m cloudspartanx_api.admin stop-messages
python -m cloudspartanx_api.admin backup "$BACKUP"
python -m cloudspartanx_api.admin end-sessions
```

Find out who could write to the database as its owner, change that password, and compare with an
older backup restored into a separate database (see "Lost database").
