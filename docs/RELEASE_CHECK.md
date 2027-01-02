# Release list for 1.0

No version 1.0 and no tag exist yet. This list is how it stood on 2 January 2027. A "Must" row has
to be Yes before the release. The others may stay open if the release text says so.

"Yes" means that a program in this repository shows it, on simulated clouds. It does not mean that
it was tried on a real cloud or with a real service.

| What | Must | State | Proof or who |
| --- | --- | --- | --- |
| The whole product once, from a check to a restore, on simulated clouds | Yes | Yes | `tools/release_check.py` |
| Containers, backup and restore | Yes | Yes | `tools/compose_smoke.py`, in every pull request |
| An update from an older database keeps the data | Yes | Yes | `tests/api/test_api_phase14.py`, `tools/migration_check.py` |
| The API text and the code agree | Yes | Yes | `tools/api_docs.py`, in every pull request |
| No known problem in the packages of the API and the website | Yes | Yes on 2 January 2027, repeat on the release day | `docs/PACKAGES.md` |
| Reused parts are named, also Ward | Yes | Yes | `tests/test_phase14.py` |
| Sign-in with a company login, against Keycloak in a container | Yes | Yes | `tools/keycloak_check.py`, in every pull request |
| Two copies of the API on a Kubernetes cluster of the test | No | Yes | `tools/kind_check.py`, in every pull request |
| The two pull requests are read and merged by a person | Yes | Open | Project owner |
| First read-only scan of a real AWS account | Yes | NOT RUN | Project owner |
| Sign-in and saved runs on the live site | Yes | NOT RUN | Project owner |
| The GitHub Action in a second repository | Yes | NOT RUN | Project owner |
| First read-only scan of a real Azure subscription | No, say it in the release text | NOT RUN | Project owner |
| First read-only scan of a real Google Cloud project | No, say it in the release text | NOT RUN | Project owner |
| Sign-in with the company login of a real provider | No | NOT RUN | Project owner |
| Messages to real Slack, Jira, GitHub or a SIEM | No | NOT RUN | Project owner |
| Runs with a real AI model for the parts after Phase 4 | No, AI is optional | NOT RUN | Project owner |
| Training of the own small model | No, it is off | NOT RUN | Project owner |
| Feedback of 3 to 5 people | No, but strongly advised | NOT RUN | Project owner |
| A place on the internet for the API | No, it runs on your computer or servers | Open | Project owner |
| A try on AWS servers (it costs money: first an estimate, then a yes) | No | NOT RUN | Project owner |
| Newer prices than these: AWS of 2026-12-28 (US East) and 2026-12-29, Azure and Google Cloud of 2027-01-01 | No | Open | `tools/prices.py` |
| Applying changes to a cloud ([decision](decisions/0002-apply.md)) | No, it is not in 1.0 | Not built | Project owner |

## What only you can do, in this order

The times are rough guesses for a person who does it the first time. Nobody measured them.

1. Read and merge the first [pull request](https://github.com/Ayushxsingh100/CloudSpartanX/pull/29),
   then the [second one](https://github.com/Ayushxsingh100/CloudSpartanX/pull/30): about 3 hours.
   Look at the two lines of `.gitleaksignore`, and at the
   [report of the first day](day/REPORT.md#final-report).
2. Scan a real AWS account, read-only (NOT RUN so far): about 45 minutes. [Steps](AWS_SETUP.md#minimal-read-only-iam-policy).
3. Put the website and sign-in live: about 45 minutes. [Steps](GO_LIVE.md).
4. Use the GitHub Action in a second repository: about 30 minutes. [Steps](GITHUB_ACTION.md#copyable-workflow).
5. Scan a real Azure subscription and a real Google Cloud project: about 60 minutes.
   [Azure](AZURE_SETUP.md#set-it-up), [Google Cloud](GCP_SETUP.md#set-it-up).
6. Give the product to 3 to 5 people: about 2 hours. [Steps](USER_TRIAL.md#steps-about-15-minutes).
7. If you want AI: run the tests with a real model: about 3 hours.
   [Steps](USER_GUIDE.md#test-a-model-with-one-command), [marks](../evals/PASS_MARKS.md).
8. Do the release day below: about 30 minutes. [Steps](#on-the-release-day).

## On the release day

1. All "Must" rows are Yes.
2. Run `python tools/prices.py`, `pip-audit -r requirements-api.lock` and `npm audit` again.
3. Set `version = "1.0.0"` in `pyproject.toml`, and in `CHANGELOG.md` change "Unreleased" to "1.0.0"
   with the date.
4. Write in `README.md` what was tried on real clouds, and remove "no version 1.0 is released".
5. Merge, wait for green checks on `main`, and only then make the tag `v1.0.0` and the release on
   GitHub.
