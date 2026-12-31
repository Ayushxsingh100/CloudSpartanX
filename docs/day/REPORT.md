# Day run report

Work branch `feature/day-1`, from `origin/main` at `10c0cef`.

## Start

- `tools/local_db.py` started a real PostgreSQL on Windows without any change. The 34 API tests
  that were there passed against it, none skipped.
- Playwright used the Edge of Windows.

## Phase 0: the wrong Passes that were left

What works: `check` gives `Pass` for a change on an engine type only when a rule judges it
(`src/cloudspartanx/pass_table.py`). A server moved into a group that is open to the internet:

```
cloudspartanx check --old old --new new
Result: NOT_CHECKED
  - changed attribute not judged: aws_instance.web.vpc_security_group_ids (the new groups let in
    port 3389 from 0.0.0.0/0, which was not let in before)
exit 2
```

Also repaired: the in-browser checker of the website could not be imported since Phase 10, because
`web/scripts/build-checker.mjs` did not pack the newer modules.
