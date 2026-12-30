# Night 4 report

## Phase 15: the whole AWS account

All 16 points have a test in `tests/acceptance/test_phase_15.py`. `upload` and `/accounts` are
tested in `tests/api/test_api_phase15.py`, which needs PostgreSQL and runs in the `api` job on
GitHub (it was not run on this computer: no PostgreSQL here).

A real command on the simulated AWS:

```
> cloudspartanx scan --fake --region us-east-1 --region eu-west-1 --out myscan
Wrote scan set index to myscan\scan-set.json (2 entries).
  account ...9012, eu-west-1: complete
  account ...9012, us-east-1: complete
Findings (3):
  - [High] CLOUDTRAIL_MISSING: No CloudTrail trail records the regions eu-west-1, us-east-1 (account ...9012, us-east-1)
  - [Medium] VPC_FLOW_LOGS_MISSING: VPC vpc-8570a57f2859d0780 has no active flow logs (account ...9012, eu-west-1)
  - [Medium] VPC_FLOW_LOGS_MISSING: VPC vpc-28f7ee8161beb930b has no active flow logs (account ...9012, us-east-1)
```

A choice that a person should look at: the list of kept tags has `Owner`, and an older test says
that the address `secret-owner@example.com` in an `Owner` tag must not be in a snapshot. Both are
true because the part after `@` is cut: the snapshot holds `secret-owner@***`. No test was changed.

One older test (`test_check_connection_states` in `tests/test_phase15.py`) now gives the profile
it uses in a credentials file of its own, so that no test reads the AWS login of this computer.
Its expected results are the same.

Found by attacking the finished work (refused permissions, half-read lists, odd names, empty
sets, reversed order), and repaired: a half-read list of listener rules counted as read; a set
with nothing read showed `0` findings; a region name like `../x` or `EU-WEST-1` was accepted; a
tag named like a secret was copied when a user asked for it; the order of saved findings followed
the order of the AWS answer.

Known limit: `guardian` on a scan set does not yet list the findings of the scan (Phase 20,
point 20-01).
