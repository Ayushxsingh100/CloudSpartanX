# CloudSpartanX

> This code is written with an AI coding assistant under the authors' direction.

## What it is

CloudSpartanX looks for security problems in Terraform code and in AWS, Azure and Google Cloud
accounts. It proposes a change in the code for some of them, and fixed rules then check the change:
**Pass**, **Block** or **Not checked**. An unknown is never a Pass. An AI may propose, and it is
never asked to decide. The product only reads your cloud. A person applies a change.

**Status: no version 1.0 is released.** Everything below works on simulated clouds and in tests.
See [the release list](docs/RELEASE_CHECK.md).

## Try it in five minutes

You need Python 3.12 and Git. You need no cloud account and no AI model.

```powershell
git clone https://github.com/Ayushxsingh100/CloudSpartanX.git
cd CloudSpartanX
py -3.12 -m venv .venv
.venv\Scripts\activate
python -m pip install --no-deps -e ./engine
python -m pip install -e ".[fake,api]"

# A few questions, then the next three commands for you. It changes nothing.
cloudspartanx start

# Is the repaired demo code safe to merge? 0 is Pass, 1 is Block, 2 is Not checked.
cloudspartanx check --old demo/terraform --new demo/terraform-repaired

# Scan a simulated AWS account that is built from the demo code, and look at the problems.
cloudspartanx scan --fake --code demo/terraform --snapshot-out snapshot.json
cloudspartanx findings --snapshot snapshot.json --data findings
cloudspartanx guardian --snapshot snapshot.json

# Which checks exist for which cloud
cloudspartanx guardian --checks

# The whole product once, on simulated clouds, with a small local test database. Under 5 minutes.
python -m pip install pixeltable-pgserver==0.7.2
python tools/release_check.py
```

On Linux or macOS the third and fourth command are `python3.12 -m venv .venv` and
`source .venv/bin/activate`.

To try the service with sign-in, people and approvals on your computer, without Docker:

```powershell
python tools/try_locally.py
```

Then follow [one story, from the first start to Trusted](docs/USER_GUIDE.md).

## Pictures

Made from real output by `tools/readme_pictures.py`:

```powershell
python tools/readme_pictures.py
```

![A check of the repaired demo code: Pass, with each rule](docs/images/check.svg)

![The command start asks a few questions and shows three commands](docs/images/start.svg)

## Honest limits

- No scan was run on a real AWS, Azure or Google Cloud account. All of it is tested on simulated
  ones.
- It does not find every problem. Many checks exist only for AWS
  (`cloudspartanx guardian --checks` shows which).
- Many real Terraform folders get **Not checked**. In the
  [trial on public code](docs/TRIAL.md), about 135 of 226 AWS folders stayed Not checked.
- AI fixes are written only for open SSH, and were measured on a few small cases
  ([results](docs/AI_RESULTS.md)). Most AI parts were never run with a real model.
- It does not apply changes to a cloud.
- Sign-in on a live site and the GitHub Action in a second repository were not tried.

## What you can do

| You want to | Command or place |
| --- | --- |
| Check a Terraform change | `cloudspartanx check`, or the [GitHub Action](docs/GITHUB_ACTION.md) |
| Read AWS, Azure or Google Cloud | [AWS](docs/AWS_SETUP.md), [Azure](docs/AZURE_SETUP.md), [Google Cloud](docs/GCP_SETUP.md) |
| Get a fix and check it | `cloudspartanx fix`, `propose`, `verify` |
| See what depends on a resource | `cloudspartanx impact` |
| Write a rule in plain English | `cloudspartanx guard explain` |
| See costs | `cloudspartanx cost`, `money` |
| Work in a team with roles and approvals | [API and database](docs/API.md) |
| Click instead of type | The [website](web/), with a tour and a demo that need no sign-in |

## Documents

- [User guide](docs/USER_GUIDE.md), [API guide](docs/API.md), [going live](docs/GO_LIVE.md), [runbook](docs/RUNBOOK.md)
- [What is finished, with proof](docs/SCOPE_STATUS.md), [release list](docs/RELEASE_CHECK.md), [changes](CHANGELOG.md)
- [Security](docs/SECURITY.md), [speed](docs/SPEED.md), [packages and licences](docs/PACKAGES.md)
- [Scope](docs/SCOPE.md) and the decisions [0001](docs/decisions/0001-platform-base.md) and [0002](docs/decisions/0002-apply.md)

## License

Apache License 2.0 — see [`LICENSE`](LICENSE). Verification engine adapted from [DAIL](https://github.com/Ayushxsingh100/DAIL) (`dail-v1.0`).

The guard rules in plain English are partly adapted from [Ward](https://github.com/Vanshdeep001/Ward) by Vanshdeep Srivastava, used with the author's permission and not under the Apache License. See [`third_party/ward/README.md`](third_party/ward/README.md).
