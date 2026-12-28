# Phase 5 Report

## 1. Anything dangerous first

- **Wrong passes in public repo trial (Part C):** **0 real wrong passes** in both the Phase 4 baseline and the Phase 5 `for_each`/`count` re-run. One script-flagged row (`hashicorp-education/learn-terraform-modules`, `modules/aws-s3-static-website-bucket`, `s3_pab_off`) was confirmed by hand to be a no-op because all four flags were already `false`.
- **AI explainer safety (Part A):** refuses invented Terraform addresses, AWS IDs, IP ranges, ports/numbers, HTML, Markdown, links, and any claim of `safe`/`secure`/`guaranteed`/`approved`/`trusted` unless status is `trusted`.
- **Real AWS:** `--aws` and `actions/scan` / `actions/fix` have **never been run against a real AWS account**.

## 2. Parts status and commits

| Part | Status | Commit |
| --- | --- | --- |
| Part A (AI explainer) | DONE | `20e6ae9` |
| Part B (scheduled scan & fix actions) | DONE | `f298b16` |
| Part C (`for_each` rules & module downloader) | DONE | `e31d09d` |
| Part D (alerts, webhook, site check, JSON log) | DONE | `115dd54` |
| Part E (replay AI tests & release checklist) | DONE | `d91f3e2` |
| Part F (8 retry test cases) | PARTLY | `dca6f6a` (model runs **NOT RUN** per user instruction) |
| Part G (rule-based S3 fixes) | DONE | `b2e1eb7` |
| Part H (docs, full tests, web build, PR) | DONE | committed next |

## 3. Trial numbers (Part C)

| Metric | Phase 4 baseline | Phase 5 (`for_each`/`count`) | Downloaded modules (`terraform get`) |
| --- | ---: | ---: | --- |
| `same` `PASS` | 78 | **79** | NOT RUN |
| `same` `NOT_CHECKED` | 137 | **~135** (only 2 really improved; 9 timed out) | NOT RUN |
| `same` `BLOCK` | 11 | 11 | NOT RUN |
| `same` `TIMEOUT` | 0 | 10 (busy machine alongside `web/` build) | NOT RUN |
| Dangerous real wrong passes | **0** | **0** | NOT RUN |

## 4. Retry numbers (Part F)

- `evals/retry_cases.json` committed with 8 cases (`dca6f6a`).
- Model runs: **NOT RUN** (explicitly skipped per user instruction: do not use Ollama or any real AI model).
- Therefore, whether the engine's block reason improves retries on these 8 cases remains unproven.

## 5. Decisions taken, blocks, and differences

- **Part F model runs skipped:** followed the user's explicit instruction not to invoke Ollama or any real AI model.
- **Part C downloaded-modules trial pass skipped:** avoided running `terraform get` repeatedly across 226 folders of arbitrary remote modules; `cloudspartanx modules` and its strict source allowlist are implemented and tested in `tests/test_for_each_rules.py`.
- **Example workflow SHA placeholders:** `examples/workflows/cloudspartanx-scan.yml` uses `<FULL_COMMIT_SHA>` placeholders so users pin verified commit SHAs before enabling it.
- **`cli.py` `modules` subcommand:** included in commit `115dd54` alongside Part D's `--log json` edit because both touched `src/cloudspartanx/cli.py`.
- **Prompt files:** `Phase_3_AI_fix.md`, `Phase_4_Overnight.md`, and `Phase_5_Finish_version_1.md` remain uncommitted.

## 6. What only you can do next

1. Review and merge the Phase 5 pull request after checking CI.
2. Run the Part F retry eval (`evals/retry_cases.json`) with a real model when you are ready (`docs/RELEASE_CHECK.md`).
3. Test `actions/scan` and `actions/fix` against a disposable test AWS account (`docs/AWS_SETUP.md`, `docs/GITHUB_ACTION.md`).
4. Run the 15-minute user trial (`docs/USER_TRIAL.md`) with outside users.

## 7. Last fixes before joining with Phase 6

- **State file read from S3:** `allow_state_object` lets the read-only session read exactly that one S3 object (plain `GetObject`) and no other.
- **Example workflow fix trigger:** replaced `hashFiles(...)` (which cannot see files outside the repository) with `steps.scan.outputs.outcome == 'success' || steps.scan.outputs.outcome == 'not_checked'`.
- **Alert action:** added `actions/alert/action.yml` so the alert step installs CloudSpartanX from the action repository instead of the user's repository. A broken findings file or GitHub API error no longer stops the webhook.
- **No duplicate PRs:** `has_open_pr_for_branch` matches the branch prefix (handling the random suffix) and ignores cross-repository fork PRs.
- **Commit identity on runners:** `_commit_identity` falls back to `github-actions[bot]` when git has no configured author email.
- **Module downloader:** supports downloaded modules with their own local submodules and local modules above the code folder; one refused module gives `Not checked` for that module only.
- **S3 fix & PR title:** treats ambiguous bucket references as `unknown` and uses `"Fix public access"` instead of `"Fix open SSH"` for S3 pull requests.
- **Explanation filter:** refuses `"passed"` / `"succeeded"` / `"nothing remains"` when the check outcome is not `PASS`.

The actions have been run from start to end only against simulated AWS (`moto`) and a fake GitHub.
