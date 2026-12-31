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

## Phase 18: the guard that stays awake

All 14 points have a test in `tests/acceptance/test_phase_18.py`. The simulated AWS is `moto`,
the messages go to local fake servers, and the clock is moved by the tests.

```
$ cloudspartanx watch --once --fake --rules rules.json --data watch-data
Message: CloudSpartanX alert: server-max-6h | ec2 instance (...5408) is now alert. Flag servers running over 6 hours (account ...9012, us-east-1)
Watch round complete: 1 observation(s), 1 queued, 0 sent, 0 failed.
```

(Run with the clock moved 7 hours after the server was started.)

The scorer of the 306 test sentences, before and after the new rule types: 102 points both
times, 0 wrong answers both times (`docs/night/guard_score_before_phase18.json`). The wrong
or missed sentences were not used to tune anything.

Judgement call: the older sentences "Every server must have an owner tag" and "Nothing may run
outside us-east-1" are still refused, as their old tests expect. The refusal now names the
sentence form that works.

Found while attacking the work, and repaired: a refused sign-in stopped the watcher and no
"cannot see" message was sent; a wrong webhook or mail port was quoted in the error; an account
that never answered was shown as `account ...????`.

Known limit: a broken rules file fails each round with an error on screen; it sends no message.

NOT RUN: real AWS, real Telegram, email, Slack or webhook (out of scope).

## Phase 19: the money guard

All 13 points have a test in `tests/acceptance/test_phase_19.py`. Expected amounts are worked out
by hand. The price files were written by `tools/prices.py` from the public AWS price lists; three
prices per new region were also looked up in the raw lists by text search.

```
$ cloudspartanx money why --data watch-data --from 2026-03-03 --to 2026-03-03 --against 2026-03-01 --until 2026-03-01
  "period_usd": "2.62",  "against_usd": "1.00",  "difference_usd": "1.62",
  "parts_usd": {"new": "0.25", "gone": "-0.25", "ran_longer_or_shorter": "-0.12",
                "other_type_or_size": "1.75", "other_price_list": "0.00", "unknown": "0.00"},
  "not_explained_usd": "-0.01",
```

(Shortened; the history was written by the test helper.)

Judgement calls:
- `money forecast` assumes that time of the month without data costs like the complete days.
- `money why --from A --to B --against C --until E`: A to B is the period that is explained.
- `money whatif` assumes that a server is stopped when the first round alerts.
- Any tag value with "prod" in it counts as production, also "non-production": it only removes a command.
- `watch` now also reads load balancers, NAT gateways and addresses without `--rules`, for the money
  data. Its findings without a rules file are the same as before.

Known limits: servers are priced as Linux (others are "unknown"); public addresses that AWS gives a
server by itself, extra gp3 speed and traffic are not counted.

One probe of mine would have run `money bill --use-cost-explorer --yes` without a simulator. The
permission check of the coding tool blocked it, so nothing ran.

NOT RUN: real AWS, the real bill (out of scope).

## Phase 20: guardian and architect

All 10 points have a test in `tests/acceptance/test_phase_20.py`. There are 38 checks.

```
$ cloudspartanx architect --request "a web app with a postgres database in ap-south-1 for $100"
  "setup_id": "single-server-db",
  "estimate_usd_month": "$30.51/month",
  "price_date": "2026-12-29",
```

(Shortened. The same request for `us-east-1` gives `$23.67/month`.)

Judgement calls, please check these:
- **Two AWS calls are not in `READ_ONLY_OPERATIONS`.** A public disk copy needs
  `ec2:DescribeSnapshots` and `ec2:DescribeSnapshotAttribute`. Closed Phase 15 tests list the exact
  permissions of the scan role by hand, and I did not change them. The two calls are read-only, pass
  the same guard, and are in `OPTIONAL_READ_OPERATIONS` with an optional policy in
  `docs/AWS_SETUP.md`. This departs from the run's rule that every call is in `READ_ONLY_OPERATIONS`.
- **`watch --rules` sends data that *becomes* public.** Point 18-01 (only the rules of the file) has
  a test with a database that is public from the start. So data that is public at the first round is
  shown as a note, and data that becomes public later is sent. Without `--rules`, all of it is sent.
- A snapshot file without a `schema` field keeps the 7 older checks, as the older tests expect.

NOT RUN: real AWS (out of scope).

## Phase 17: more automatic fixes

All 11 points have a test in `tests/acceptance/test_phase_17.py`.

```
$ cloudspartanx fix-findings --findings findings.json --code code --dry-run --out out
Attempted: 1
Pull requests opened: 1
  - PR: dry-run:cloudspartanx/auto-fix-a4183776cdb4
Plan for a person (no pull request): RDS_STORAGE_UNENCRYPTED on aws_db_instance.db: encrypting an existing database replaces it. 1. Take a snapshot or backup of the existing resource. 2. Create a new encrypted one from that copy. 3. Switch over, check the data, and only then remove the old one.

$ cat out/*/patch.diff
-  publicly_accessible = true
+  publicly_accessible = false
```

(`CSX_REPO_PRIVATE=true`; without it only counts are printed.)

Found by attacking my own work, and repaired: a port open to `0.0.0.0/1` and `128.0.0.0/1` was
called "already safe"; a change with `count = 0` on the only resource crashed `check`; a backup
change on a MySQL database was Not checked.

Please check these:
- While a folder has a public database or SSH open to the internet, the engine blocks every other
  repair in that folder. I left that as it is.
- On a database that is not PostgreSQL, turning public access off is still Not checked, because
  the engine cannot judge the connection. So it gets no pull request.
- `propose` now gives the pull request text to `gh` with `--body-file`.
- Turning on encryption of an existing disk is Not checked, not Pass, because AWS replaces the disk.

NOT RUN: `tests/api` on this computer (no PostgreSQL); the `api` job on GitHub runs them.
