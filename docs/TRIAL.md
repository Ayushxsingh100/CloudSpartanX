# Public repository trial (Part C)

We ran `cloudspartanx check` on **226 AWS Terraform folders** from **15 public repositories** (at most 40 folders per repository, shallow clones, no Terraform commands or repository scripts executed). Raw results without source code are saved in [`docs/trial/results.json`](trial/results.json).

A first run copied each folder on its own. Local modules outside the folder were then missing, and two of the four database changes were not valid Terraform. This page shows the second run, where every check sees the Terraform files of the whole repository.

## Overall results

Checks: **516** (226 with unchanged code and 290 dangerous changes).

- **Wrong passes:** **0**
- **Crashes:** **0**
- **Timeouts (60s limit):** **0**
- **Unchanged code that could not be judged:** **137 of 226 folders (61%)**. This is the main limit of the product today.

| Check | Block | Not checked | Pass |
| --- | ---: | ---: | ---: |
| `same` (identical old and new) | 11 | 137 | 78 |
| `open_ssh` (add TCP/22 from `0.0.0.0/0`) | 13 | 11 | **0** |
| `open_5432` (add TCP/5432 from `0.0.0.0/0`) | 20 | 4 | **0** |
| `db_public` (`publicly_accessible = true`) | 3 | 1 | **0** |
| `s3_pab_off` (`block_public_acls = false`) | 12 | 0 | **0** |
| `iam_admin` (add `*` on `*` IAM policy) | 179 | 47 | **0** |

In 11 folders the unchanged code is already blocked because of an older problem. 30 of the 227 blocked dangerous changes are in these folders, so there the Block does not prove that the new danger was found. This is also true for 2 of the 3 blocked `db_public` changes.

One change is left out: in `hashicorp-education/learn-terraform-modules` the S3 protection was already off, so the change did nothing.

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

## Reasons for `NOT_CHECKED` with unchanged code

1. **`for_each` and other unsupported arguments on the newer security group rule types** (41 folders).
2. **Downloaded module not fetched** (39 folders). `terraform get` was not run.
3. **Nothing to verify** (27 folders with only variables, outputs, data blocks or unsupported resources).
4. **A security group that mixes inline rules and separate rules, or a similar case the engine does not support** (17 folders).
5. **A module with an unknown `count` or `for_each`** (10 folders).

3 more folders have single other reasons.

## Phase 5 update (`for_each`/`count` on newer rule types)

Re-ran `tools/trial.py` on the same 226 folders and commits (`docs/trial/results_foreach.json`):

| Metric | Phase 4 baseline | Phase 5 (`for_each`/`count`) |
| --- | ---: | ---: |
| `same` `PASS` | 78 | **79** |
| `same` `NOT_CHECKED` | 137 | **~135** (9 of the 11 that left `NOT_CHECKED` timed out; only 2 really improved to `PASS`) |
| `same` `BLOCK` | 11 | 11 |
| `same` `TIMEOUT` | 0 | 10 (ran alongside `web/` `npm ci` + build on a busy machine) |
| Dangerous `BLOCK` | 227 | 226 |
| Dangerous `NOT_CHECKED` | 63 | 54 |
| Dangerous real wrong passes | **0** | **0** |

Only **2 folders** really improved from `NOT_CHECKED` to `PASS`. The other folders that left `NOT_CHECKED` had timed out because the run shared CPU with the `web/` build; on a quiet machine, old and new code take the same time per folder.

The single row flagged `wrong_pass: true` by the script is `hashicorp-education/learn-terraform-modules` (`modules/aws-s3-static-website-bucket`, `s3_pab_off`). By hand inspection of its `main.tf`, all four flags (`block_public_acls`, `block_public_policy`, `ignore_public_acls`, `restrict_public_buckets`) were already `false`, so the mutation moved `block_public_acls = false` without changing behavior — the same no-op already excluded in Phase 4.

The second optional trial pass with `terraform get` downloading remote modules across all 226 folders was **NOT RUN** in this session to avoid downloading dozens of external remote module repositories repeatedly in the trial loop.

## Limits of this trial

- Remote modules were not downloaded.
- Only 4 folders had a database, and only one of them shows clearly that a newly public database is blocked.
- The dangerous changes are simple and were added by a script. They do not replace real pull requests.

## Night 4 update (Phase 16)

Same 226 folders and commits, run twice on the same computer with nothing else running: before the
Phase 16 changes (`docs/trial/results_night4_before.json`) and after them
(`docs/trial/results_night4_after.json`). `tools/trial_compare.py` compares them folder by folder; its
output is in `docs/trial/compare_night4.txt`.

| | Before | After |
| --- | ---: | ---: |
| Unchanged code: Pass | 80 | **98** |
| Unchanged code: Block | 11 | 11 |
| Unchanged code: Not checked | 134 | **116** |
| Unchanged code: timeout (60 s) | 1 | 1 |
| Dangerous change: Block | 235 | **277** |
| Dangerous change: Not checked | 54 | **10** |
| Dangerous change: Pass (wrong pass) | 1 | **0** |
| Dangerous change: timeout (60 s) | 1 | 1 |
| All Not checked | 188 | **126** |

The two timeouts are the same folder both times: `terraform-aws-modules/terraform-aws-iam`,
`examples/iam-role-for-service-accounts`. The slowest other check took about 57 seconds after and
53 seconds before, so it is close to the limit.

The script now leaves out a change that changes nothing, because the code already had the value.
That removes 3 checks: the one "wrong pass" before (an S3 flag that was already `false`) and two
`db_public` changes of databases that were already public. Both of those showed Block before, and
their folders still show Block with unchanged code.

Reasons that stay for `Not checked` with unchanged code:

1. A `count` or `for_each` of newer inbound rules that the engine cannot work out, mostly
   `condition ? map : {}` (38 folders).
2. A downloaded module that was not fetched (37 folders).
3. Nothing to verify (27 folders). Many are wrappers whose values come from outside.
4. A module with an unknown `count` or `for_each` (10 folders).
5. Four folders with other single reasons.
