# Release list for 1.0

No version 1.0 and no tag exist yet. "Must" items have to be Yes first. The others may stay open if the release text says so.

| What | Must | State | Who |
| --- | --- | --- | --- |
| The whole story runs on simulated AWS (`python tools/release_check.py`) | Yes | Yes | GitHub, in every pull request |
| Containers, backup and restore work (`tools/compose_smoke.py`) | Yes | Yes | GitHub, in every pull request |
| An update from the Phase 6 database keeps the data | Yes | Yes | GitHub, in every pull request |
| No known problem in the packages (`pip-audit`, `npm audit`) | Yes | Yes on 30 December 2026, repeat on the release day | Project owner or agent |
| Reused parts are named (`NOTICE`, [`third_party/ward`](../third_party/ward/README.md)) | Yes | Yes | A test checks it |
| First read-only scan of a real AWS account ([guide](AWS_SETUP.md)) | Yes | NOT RUN | Project owner |
| Sign-in and saved runs on the live site ([guide](GO_LIVE.md)) | Yes | NOT RUN | Project owner |
| The GitHub Action in a second repository ([guide](GITHUB_ACTION.md)) | Yes | NOT RUN | Project owner |
| New prices (`python tools/prices.py`) | No | From 28 December 2026 | Project owner or agent |
| Runs with a real AI model ([marks](../evals/PASS_MARKS.md)) | No, AI is optional | NOT RUN for the parts after Phase 4 | Project owner |
| Training of the own small model ([card](MODEL_CARD.md)) | No, it is off | NOT RUN | Project owner |
| Feedback of 3 to 5 people ([steps](USER_TRIAL.md)) | No, but strongly advised | NOT RUN | Project owner |
| A place on the internet for the API | No, it runs with Docker on your computer | Open | Project owner |
| A try on AWS servers | No. It costs money: first an estimate, then a yes | Open | Project owner |
| Applying changes to AWS ([decision](decisions/0002-apply.md)) | No, it is not in 1.0 | Not built | Project owner |

## On the release day

1. All "Must" rows are Yes.
2. Set `version = "1.0.0"` in `pyproject.toml`, and in `CHANGELOG.md` change "Unreleased" to "1.0.0" with the date.
3. Remove "preparation of version 1.0" from `README.md` and write there what was tried on real AWS.
4. Merge, wait for green checks on `main`, and only then make the tag `v1.0.0` and the release on GitHub.
