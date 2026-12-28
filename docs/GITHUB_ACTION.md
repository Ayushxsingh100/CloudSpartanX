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
- **Not checked:** something could not be judged (for example, an unjudged attribute, unknown value, or new unjudged folder).

Never use `pull_request_target` with this action.

## Scheduled scan, fix, and alert workflow

See [`examples/workflows/cloudspartanx-scan.yml`](../examples/workflows/cloudspartanx-scan.yml) for the three-job example using `actions/scan/action.yml` and `actions/fix/action.yml`:

- **`scan`** has `id-token: write` and `contents: read` (no code write access). It runs `cloudspartanx scan --aws`, downloads an optional `s3://bucket/key` state file into temp storage and deletes it on exit, and writes a masked findings file.
- **`fix`** has `contents: write` and `pull-requests: write` (no `id-token`). It validates the findings file strictly, skips addresses with an open PR, and runs `fix` + `propose --github` for at most 3 open-SSH findings.
- **`alert`** has `contents: read` and `issues: write`.

In public repositories (or when visibility is unknown), only counts are printed — never resource addresses. This workflow has **never been run against a real AWS account**.

Replace every `<FULL_COMMIT_SHA>` placeholder before enabling the workflow.
