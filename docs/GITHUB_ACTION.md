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

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `code` | `.` | Path to the Terraform folder relative to your repository root. |
| `not-checked` | `fail` | Set to `fail` to fail the job on Not checked, or `warn` to exit 0 while still printing a clearly named warning (never Pass). |

## Results

- **Pass:** every required rule was proven and nothing was left unjudged.
- **Block:** at least one rule failed. Block always fails the job, even when `not-checked: warn`.
- **Not checked:** something could not be judged (for example, an unjudged attribute, unknown value, or new unjudged folder).

Never use `pull_request_target` with this action.
