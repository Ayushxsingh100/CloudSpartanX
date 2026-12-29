# Decision 0002: Safe Applying of Approved Terraform Changes

**Status:** Proposal only — **NO apply workflow is built or enabled.**

## How a user's own GitHub workflow could apply safely

1. **Protected environment:** require human reviewers on the `production` GitHub environment.
2. **Pre-use gate:** run `cloudspartanx approval verify` immediately before planning; abort on any non-zero exit (expired approval, changed byte, missing server check, or unreachable API).
3. **Saved plan verified again:** run `terraform plan -out=tfplan`, verify the plan JSON only touches approved resources, and apply **that exact saved plan**.
4. **Short-lived AWS sign-in:** use GitHub OIDC (`sts:AssumeRoleWithWebIdentity`) with no stored AWS access keys, scoped strictly to `refs/heads/main`.
5. **Halfway failure handling:** stop immediately, never auto-rollback blindly, record the partial apply in the audit log, and run a complete post-apply scan to report actual state.
6. **Post-merge proof:** mark a fix **Trusted** only after a complete post-merge snapshot confirms the problem is gone and no new problems appeared.

## Decisions required from the owner before building

- Whether automated apply is ever desired (vs. keeping human-run `terraform apply`).
- Maximum acceptable blast radius per auto-applied plan.
- Exact OIDC IAM role permissions and environment reviewers.
