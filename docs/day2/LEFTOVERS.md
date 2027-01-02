# Leftovers

Searched on 2 January 2027: names that nothing mentions (an own script and `vulture`), functions
with the same body, packages that are declared, links in all Markdown files, words that promise too
much, and website code and styles that nothing uses.

## Removed

| What | From | Why it could go |
| --- | --- | --- |
| `APPROVAL_STATES` | `src/cloudspartanx/approval.py` | A list of states that nothing read; the database holds the rule. |
| `RULE_NOTICE` | `src/cloudspartanx/attr_fix.py` | A second copy of the words; `s3_fix.S3_FIX_LABEL` is the one in use. |
| `VALID_STATES` | `src/cloudspartanx/findings_lifecycle.py` | A list of states that nothing read; the database holds the rule. |
| `_SAFE_ASG_NAME_RE` | `src/cloudspartanx/money.py` | A check for group names; no command for groups is made any more. |
| `SCAN_SET_STATES` | `src/cloudspartanx/scan_set.py` | A list of states that nothing read. |
| `WATCH_STATES` | `src/cloudspartanx/watcher.py` | A list of states that nothing read. |
| `_get_member_role` | `src/cloudspartanx_api/app.py` | No route called it; the routes use all roles of a person. |
| `role_allows` | `src/cloudspartanx_api/auth.py` | No route called it; `can_perform` decides. |
| `SMALL_KINDS` | `src/cloudspartanx_api/governance.py` | A list of small kinds of change that nothing read. |
| `ROLE_RANK` | `src/cloudspartanx_api/auth.py` | Only `role_allows` read it, so it went with it. |
| `.tabs` | `web/app/globals.css` | Styles for a row of tabs that no page has. |

## Found and left as it is

- `check_source`, `run_tests` and `main` are the same in `tools/day_gate.py` and
  `tools/day2_gate.py`. Both check programs are fixed for their run and are not to be changed.
- `engine/README.md` links to `experiments/README.md` and `CITATION.cff`, which did not come with
  the engine. Nothing inside `engine/` is changed.

## Looked for and not found

- A declared package that nothing uses, in `pyproject.toml` and `web/package.json`.
- Words that promise more than the product does ("guarantee", "always safe", "never fails",
  "production ready") in the README, the guides and the website.
- A test that got lost: every test name of the commit before this one is still there.
