# Phase 15 Report: The Whole AWS Account

## What works

- **Multi-region scan sets (`src/cloudspartanx/scan_set.py`):**
  - `discover_regions()` uses `ec2:DescribeRegions(AllRegions=True)`. Opted-out regions are marked `off`. A refused call returns an explicit unknown error and never guesses.
  - `scan_account_regions()` scans up to 4 regions concurrently, each with its own guarded session and botocore retry limit (`max_attempts=5, mode="standard"`).
  - Global services (`s3`, `iam`) are scanned only in the home region per account; other regions mark those reads `not_asked` so bucket findings appear once.
  - CloudTrail is judged account-wide; an incomplete region marks a missing multi-region trail as `not_checked`.
  - `cloudspartanx-scan-set-1` (`scan-set.json`) stores relative paths and SHA-256 digests; `load_scan_set()` rejects path escapes (`..`, absolute paths) and tampered hashes.
  - `summarize_scan_set()` prints `"at least <N>"` whenever any region is `partial`, `failed`, or has `not_checked` items.
- **Multi-account connections (`src/cloudspartanx/connections.py`, `examples/connections.toml.example`):**
  - `load_connections()` reads `connections.toml` (gitignored) via `tomllib`, refuses inline access keys / external IDs / secret fields, refuses duplicate enabled accounts.
  - `open_connection_session()` assumes roles with `sts:AssumeRole` through the read-only guard and checks `GetCallerIdentity().Account` against the account in `role_arn`.
  - `cloudspartanx connect template`, `cloudspartanx connect new-id`, and `cloudspartanx connect check`.
  - CloudFormation role template uses the exact sorted `READ_ONLY_IAM_ACTIONS` set and requires `ExternalId` with no default.
- **More services, sanitizers, checks (`src/cloudspartanx/phase15_checks.py`, `snapshot.py`):**
  - Added `SNAPSHOT_SHAPE` and `build_snapshot()` support for NAT gateways, EIPs, ECS clusters/services/task definitions, ELBv2 load balancers/listeners/target groups, classic ELB, Auto Scaling groups, CloudWatch alarms, IAM instance profiles, and IAM roles.
  - `sanitize_task_definition()` drops `environment`, `secrets`, `command`, `entryPoint`, `dockerLabels`, `logConfiguration`, and `extraHosts` immediately.
  - `filter_allowed_tags()` keeps only allowlisted tags (`Name`, `Owner`, `Environment`, `Project`, `ExpiresOn`), redacted via `Redactor` and capped at 128 chars.
  - Four three-valued checks (`problem` / `clean` / `not_checked`): `ELB_HTTP_NO_HTTPS_REDIRECT`, `ECS_TASK_PRIVILEGED`, `ECS_SERVICE_PUBLIC_IP`, `IAM_ROLE_PUBLIC_TRUST` (wildcard principal with unjudged `Condition` -> `not_checked`).
- **Dependency map (`src/cloudspartanx/dep_graph.py`):**
  - Added edges for ELBv2/ELB, ECS services/task definitions, ASGs, NAT gateways, EIPs, and IAM instance profiles.
  - Updated `_READS_NEEDED` and `_NEVER_READ`; old snapshots missing the new reads still answer `unknown`.
- **API:** added `GET /v1/projects/{project_id}/accounts` returning each account/region with its latest snapshot state and age.
- **IAM policy:** updated `READ_ONLY_OPERATIONS` in `src/cloudspartanx/aws_session.py` and synced `docs/AWS_SETUP.md`.

## Simulated vs real / NOT RUN

- **Simulated only:** multi-account/multi-region scans tested with `moto` and fake STS sessions.
- **NOT RUN:** live AWS accounts, real IAM `AssumeRole`, real `ecs`/`elbv2`/`elb`/`autoscaling`/`cloudwatch` API responses (moto extras for those services are not installed in the base `fake` extra).
