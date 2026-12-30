# Phase 14 report: release preparation

**Status: preparation DONE. No version 1.0, no tag, no release.** This replaces the report of the night run, whose check used hand-made values.

| Part | State | Where |
| --- | --- | --- |
| A. The whole story with the real commands, 9 steps | DONE | `tools/release_check.py`, runs in the tests |
| B. Security: every API route needs a token, packages checked, weak points written down | DONE | [SECURITY.md](SECURITY.md), `tests/api/test_api_phase14.py` |
| C. Backup and restore, tried with real containers. Update from the Phase 6 database with data | DONE | `tools/backup.py`, `tools/compose_smoke.py`, `tests/api/test_api_phase14.py` |
| D. Speed with 1,000 and 5,000 resources and 20 readers at once | DONE | [SPEED.md](SPEED.md), `tools/speed.py` |
| E. Clean up | Two functions that nothing used were removed | |
| F. README, status with proof, list of packages and licences | DONE | [README](../README.md), [SCOPE_STATUS.md](SCOPE_STATUS.md), [PACKAGES.md](PACKAGES.md) |
| G. Release list | DONE | [RELEASE_CHECK.md](RELEASE_CHECK.md) |
| Credit for the parts adapted from Ward by Vanshdeep Srivastava | DONE | `NOTICE`, `third_party/ward/README.md` |

## Found and repaired on the way

- The API refused snapshots above 1 MB, about 2,500 resources. It now takes up to 8 MB for a snapshot, and only there.
- The resources of a snapshot were saved one by one. They are now saved together.

## Not checked

The security list from the old specification (a PDF) was not used; the review followed an own list. Real AWS, a real AI model, the live sign-in and the internet were not part of this phase. `terraform validate` in `release_check.py` is a stand-in unless you give `--mirror`.
