# CloudSpartanX

CloudSpartanX finds security problems in AWS, proposes a fix in the Terraform code, and proves that the fix is safe before a person merges it. After the merge it scans again, and only then it calls the fix **Trusted**. It never changes AWS itself.

> This code is written with an AI coding assistant under the authors' direction.

**Status: preparation of version 1.0.** Everything below works on simulated AWS and in tests. A run on a real AWS account is still to be done. See [the release list](docs/RELEASE_CHECK.md).

## How it works

```
 AWS (read only)          Terraform code            A wish in plain words
      |                        |                    "double my EC2 instances"
      v                        |                             |
   1. Scan ----------> 2. Match by state ID                  |
      |                        |                             |
      v                        v                             v
  Snapshot, map,        3. Fix from an AI  <----------  Planned change
  guard rules           (at most 3 tries)                    |
                               |                             |
                               v                             v
                    4. Check by fixed rules, never by the AI
                       Pass  /  Block  /  Not checked
                               |
                               v
                    5. Pull request, a person decides
                               |
                               v
                    6. Second scan  ->  Trusted, or not
```

An unknown value is never a Pass. The AI only proposes. The check engine decides.

## Start in five minutes

You need Python 3.12 and Git. You need no AWS account and no AI model.

```powershell
git clone https://github.com/Ayushxsingh100/CloudSpartanX.git
cd CloudSpartanX
py -3.12 -m venv .venv
.venv\Scripts\activate
python -m pip install --no-deps -e ./engine
python -m pip install -e ".[fake]"

# The whole story on simulated AWS, in about 20 seconds
python tools/release_check.py

# Your own code: 0 is Pass, 1 is Block, 2 is Not checked
cloudspartanx check --old path\to\old --new path\to\new
```

On Linux or macOS use `python3.12 -m venv .venv` and `source .venv/bin/activate`.

## What you can do

| You want to | Command or place |
| --- | --- |
| Check a Terraform change | `cloudspartanx check`, or the [GitHub Action](docs/GITHUB_ACTION.md) |
| Scan AWS and find problems | `cloudspartanx scan --fake`, or `--aws` with a [read-only role](docs/AWS_SETUP.md) |
| Get a fix from an AI and check it | `cloudspartanx fix`, `propose`, `verify` |
| See what depends on a resource | `cloudspartanx impact` |
| Write a rule in plain English | `cloudspartanx guard explain` |
| Change servers with a sentence, with the cost | `cloudspartanx change`, `cost` |
| Find changes made outside Terraform | `cloudspartanx drift` |
| Ask questions, or connect an AI tool | `cloudspartanx ask`, `mcp` |
| Work in a team with roles and approvals | [API and database](docs/API.md) in Docker |
| Click instead of type | The [website](web/), with a demo that needs no sign-in |

Every command is explained in the [user guide](docs/USER_GUIDE.md).

## What it does not do

- It does not apply changes to AWS.
- It does not judge everything. Many real Terraform folders still get "Not checked" (see below).
- It writes AI fixes only for open SSH. Some S3 problems get a fix from a fixed rule. IAM problems go to a person.
- It reads one AWS region in one scan. The cost is an estimate for `us-east-1`.
- It was not tried on a real AWS account so far.

## Measured results

- **Public repository trial ([`docs/TRIAL.md`](docs/TRIAL.md)):** 226 AWS Terraform folders from 15 public repositories. **0 real wrong passes** in both runs. Only **2 folders** really improved from `NOT_CHECKED` to `PASS` (**~135 of 226 still `NOT_CHECKED`**; the other 9 folders that left `NOT_CHECKED` timed out on a busy machine).
- **`.tfvars` files:** values set in `.tfvars` / `.tfvars.json` files are not read by the rules, so changed code using them reports **`Not checked`** instead of `Pass`.
- **AI fixes for open SSH ([`docs/AI_RESULTS.md`](docs/AI_RESULTS.md)), local model `phi4-mini:3.8b`:** on 10 new cases, **9 good fixes with the notes and 8 without**. On the 13 earlier cases, **11 and 10**. No dangerous fix was accepted, and no hidden instruction was followed. One run per case is a small sample, so the advantage of the notes is not proven.
- **Retry test (`evals/retry_cases.json`):** 8 cases committed; model runs **NOT RUN** (skipped per user instruction).
- **Rule-based S3 fixes (`s3_fix.py`):** label `"made by a rule, not by AI"`; website/public/unknown buckets go to a person. IAM findings still go to a person.
- **Real AWS:** `--aws` and the scheduled scan/fix actions (`actions/scan/`, `actions/fix/`) were only tested with simulated AWS so far.

## Website and API

`web/` is a static Next.js site: a demo at `/`, sign-in at `/login`, saved runs at `/runs`, and eight project pages. The project pages read the API if `NEXT_PUBLIC_API_URL` is set. Without it they show saved answers, marked as example data.

`src/cloudspartanx_api/` is an optional service with FastAPI, PostgreSQL 17, row level security, API tokens and a separate worker. It runs on your computer with Docker Compose. There is a [backup and restore](docs/API.md#backup-and-restore).

## Documents

- [User guide](docs/USER_GUIDE.md), [API guide](docs/API.md), [going live](docs/GO_LIVE.md)
- [What is finished, with proof](docs/SCOPE_STATUS.md), [release list](docs/RELEASE_CHECK.md), [changes](CHANGELOG.md)
- [Security](docs/SECURITY.md), [speed](docs/SPEED.md), [packages and licences](docs/PACKAGES.md)
- [Scope](docs/SCOPE.md) and the decisions [0001](docs/decisions/0001-platform-base.md) and [0002](docs/decisions/0002-apply.md)

## License

Apache License 2.0 — see [`LICENSE`](LICENSE). Verification engine adapted from [DAIL](https://github.com/Ayushxsingh100/DAIL) (`dail-v1.0`).

The guard rules in plain English are partly adapted from [Ward](https://github.com/Vanshdeep001/Ward) by Vanshdeep Srivastava, used with the author's permission and not under the Apache License. See [`third_party/ward/README.md`](third_party/ward/README.md).
