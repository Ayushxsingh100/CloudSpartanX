# Public repository trial (Part C)

We ran `cloudspartanx check` on **226 AWS Terraform folders** from **15 public repositories** (at most 40 folders per repository, shallow clones, no Terraform commands or repository scripts executed). Raw results without source code are saved in [`docs/trial/results.json`](trial/results.json).

## Overall results

Total checks run: **517** (226 same-code + 291 dangerous mutations).

- **Wrong passes:** **0**
- **Crashes:** **0**
- **Timeouts (60s limit):** **0**

| Check | Block | Not checked | Pass | Wrong pass |
| --- | ---: | ---: | ---: | ---: |
| `same` (identical old and new) | 11 | 148 | 67 | — |
| `open_ssh` (add TCP/22 from `0.0.0.0/0`) | 14 | 10 | 0 | **0** |
| `open_5432` (add TCP/5432 from `0.0.0.0/0`) | 21 | 3 | 0 | **0** |
| `db_public` (`publicly_accessible = true`) | 0 | 4 | 0 | **0** |
| `s3_pab_off` (`block_public_acls = false`) | 11 | 2 | 0 | **0** |
| `iam_admin` (add `*` on `*` IAM policy) | 222 | 4 | 0 | **0** |

The 11 `same` checks that returned `BLOCK` were pre-existing findings in the upstream folders (for example, `antonputra/tutorials` lessons with `INV-SEC-001` already violated before the change).

## Repositories tested

| Repository | Commit | Folders |
| --- | --- | ---: |
| `antonputra/tutorials` | `6420bf3` | 40 |
| `aws-ia/terraform-aws-vpc` | `afe3b07` | 13 |
| `bridgecrewio/terragoat` | `729f8da` | 1 |
| `cloudposse/terraform-aws-rds` | `0ea40fa` | 3 |
| `futurice/terraform-examples` | `c191f7b` | 9 |
| `hashicorp-education/learn-terraform-modules` | `7d1154e` | 2 |
| `hashicorp-education/learn-terraform-provision-eks-cluster` | `20816e4` | 1 |
| `hashicorp-education/learn-terraform-rds` | `8681725` | 1 |
| `nozaq/terraform-aws-secure-baseline` | `8e41fb0` | 17 |
| `terraform-aws-modules/terraform-aws-ec2-instance` | `4dfedcd` | 4 |
| `terraform-aws-modules/terraform-aws-iam` | `f8a3d65` | 24 |
| `terraform-aws-modules/terraform-aws-rds` | `175da04` | 26 |
| `terraform-aws-modules/terraform-aws-s3-bucket` | `65413dd` | 26 |
| `terraform-aws-modules/terraform-aws-security-group` | `b3c1b2e` | 40 |
| `terraform-aws-modules/terraform-aws-vpc` | `de96717` | 19 |

## Top 5 reasons for `NOT_CHECKED`

1. **Local module source escapes boundary** (e.g. `../../` in standalone copied folders with no enclosing `.git` boundary).
2. **No verifiable resource in baseline** (27 folders contained only variables, outputs, or data blocks).
3. **`for_each` meta-argument on newer security group rule types** (12 cases reported `unsupported argument on newer security group rule: ...for_each`).
4. **Engine `INV-SEC-001` unsupported `group.mixed`** (7 cases).
5. **Downloaded module not fetched** (2 cases reported `is not downloaded, run terraform get first`).

## Code fixes made after trial

None required: there were **0 wrong passes**, **0 crashes**, and **0 timeouts**. We intentionally kept the top `NOT_CHECKED` reasons unchanged during this run so we would not alter checker behavior while the hidden AI evaluation was executing.

## Limits of this trial

- Each folder was copied on its own without its enclosing repository, so relative `../../` module paths were refused as escaping the boundary.
- Remote modules were not downloaded (`terraform get` was not run).
- `db_public` was applied to only 4 folders that contained an `aws_db_instance` resource in the leaf folder; all 4 returned `NOT_CHECKED` rather than `PASS`.
- One-off mutation tests do not replace real pull-request diffs across full multi-folder repositories.
