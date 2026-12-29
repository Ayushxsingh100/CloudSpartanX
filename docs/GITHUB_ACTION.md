# Using CloudSpartanX in GitHub Actions

You can run `cloudspartanx check` directly inside your own GitHub Actions workflow. It needs only `contents: read`, no AWS credentials, and no secrets.

> Always pin the action to a full commit SHA rather than a branch name or mutable tag.

## Copyable workflow

Create `.github/workflows/cloudspartanx.yml` in your repository:

```yaml
name: CloudSpartanX Check

on:
  pull_request:
    branches: [main]

permissions:
  contents: read

jobs:
  check:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v6
        with:
          fetch-depth: 0

      - uses: Ayushxsingh100/CloudSpartanX@<FULL_COMMIT_SHA>
        with:
          code: infra/envs/prod
          not-checked: fail
```

The check compares the target branch with the merge result of the pull request. It never loads Python files from your repository.

Protect the workflow file itself, for example with a `CODEOWNERS` rule. A pull request that changes the workflow can also change or remove the check.

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `code` | `.` | Path to the Terraform folder relative to your repository root. |
| `not-checked` | `fail` | Set to `fail` to fail the job on Not checked, or `warn` to exit 0 while still printing a clearly named warning (never Pass). |
| `comment` | `false` | Set to `true` to post or update a single pull request comment per checked folder. Needs `pull-requests: write` and `github-token`. Failures only warn and never change the check verdict. |
| `github-token` | `""` | Token used when `comment: true` (typically `${{ secrets.GITHUB_TOKEN }}`). Only updates comments authored by the token's own account. Use the workflow's own token or a personal token; other GitHub Apps are not supported. |

## Results

- **Pass:** every required rule was proven and nothing was left unjudged.
- **Block:** at least one rule failed. Block always fails the job, even when `not-checked: warn`.
- **Not checked:** something could not be judged (for example, an unjudged attribute, unknown value, a value from a `.tfvars` file, or a new unjudged folder).

> **Note on `.tfvars` files:** Terraform rules read only the `default` of each variable. When code changes and uses a variable set in a `.tfvars` or `.tfvars.json` file, `cloudspartanx check` reports **Not checked** so a replaced default can never become a false Pass.

Never use `pull_request_target` with this action.

## Scheduled scan, fix, and alert workflow

See [`examples/workflows/cloudspartanx-scan.yml`](../examples/workflows/cloudspartanx-scan.yml) for the scheduled workflow using `actions/scan`, `actions/fix` and `actions/alert`:

- **Public repositories:** workflow artifacts can be downloaded by anyone, so the example runs scan and fix in **one job** with the findings file kept only in `${{ runner.temp }}`. `AWS_*` variables and credential files are cleared before the fix step starts. Only counts are printed in logs, job summaries, issues, and webhooks.
- **Private repositories:** you may split scan and fix into two jobs and pass the findings file via an artifact with `retention-days: 1`.
- **Exit codes:** exit code `2` (`Not checked`) does not stop the workflow or lose the findings file; exit code `3` (tool error) skips fixing and still runs the alert step (`if: always()`).
- **Guard rules:** make a file with `cloudspartanx guard explain --rule "..." --out .cloudspartanx/guard-rules.json`, commit it, and give its path as `guard-rules` to `actions/scan`. Broken rules then show up in the same alert issue. The role needs the read permissions for the wider scan in `docs/AWS_SETUP.md`. Without them the scan says Not checked. A public repository also shows your rules to everyone, so do not write private names into them.
- **Second scan:** after a person merges and applies a fix pull request, run `cloudspartanx verify --aws` (for SSH or S3) with your state file to mark the fix **Trusted**.

Four things to know first:

1. In the repository, open Settings, Actions, General, and allow GitHub Actions to create pull requests.
2. Keep `infra/envs/prod` and the region in the example equal to your own folder and region.
3. One open SSH rule in a folder blocks other fixes in that folder, so the S3 fix comes after the SSH fix is merged.
4. A fix pull request names the open resource. In a public repository everybody can read it, so remove the fix step there if you do not want that.

This workflow has **never been run against a real AWS account**.

Replace every `<FULL_COMMIT_SHA>` placeholder before enabling the workflow.
