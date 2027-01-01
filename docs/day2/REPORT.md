# Second day run report

Work branch `feature/day-2`, from `feature/day-1` at `c06e9ac`.

## Phase A: a second look at the first day

What works: pages for organisations, teams, invitations, approval rules and AI settings; a check
and a fix from the Jobs page; one story from an empty start to a Trusted fix that a test runs word
by word (`docs/USER_GUIDE.md`). Real output of the end of that story:

```
cloudspartanx approval verify --project <project> --id <fix> --old demo/terraform --new demo/terraform-repaired
Yes: this exact code is approved, and a fresh check passes

cloudspartanx approval list --project <project>
24d036d2-c297-4c74-a3d1-1c7c5c568292  trusted   aws_security_group_rule.app_ssh_public  version a684f3af5b3c
```

Found and repaired while doing it:

- One list of names took 84 seconds with about 950 people and 450 projects (migration `0019`).
- Two simulated scans shared no resource, so a fix could never become Trusted.
- A crash could make a second ticket; a role removed during an approval could leave it counting.
- Names of only spaces or hidden characters were accepted for organisations and teams.

What I am honest about:

- `tools/mutate.py` puts 35 mistakes in on purpose. 18 of them are noticed only by tests added for
  A-07 (`docs/day2/MUTATIONS.md`). For M33 and M34 I did not check whether an older website test
  would have noticed them.
- The test of A-02 was first seen to fail only after its code: I removed the page to see it fail.
- The test of A-10 passed on its first run. To see that it can fail I broke a migration on purpose.
- The 10 website runs in a row of A-11 were made on this computer. Earlier series failed: builds
  without memory, then slow lists, then the keyboard test. Each cause is in the commit of A-11.
  The runs came before the last changes of A-12.
- Older test changed: `test_25_17` in `tests/api/test_day_25.py` now waits for the column "Score" of
  the list of findings. Before, the dashboard's link of the same name ended its wait too early. Its
  expected results are the same.
- `.github/workflows/ci.yml`: the API job fetches the whole history, because the test of A-10 runs
  the code of `main`.
- After an answer of Jira or GitHub that was lost, making a ticket waits 10 minutes. A search that
  is more than 10 minutes behind could still give a second one.
- Names of projects may still be blank. Listing projects takes about 0.3 s with 1000 projects.
- Simulated AWS is not AWS. No real account was scanned.
- The first two runs of `close A` failed. One: my own tests left AI requests waiting, and
  `test_26_08` took one of them; they clean up now. Two: `test_27_03` (load, with time limits)
  failed once among four test jobs at a time. Alone it passed 3 of 3, and the next `close A` passed.
  I did not find which of its limits was passed, because the check keeps only the end of the output.
- Pushing the branch made the repository's own Vercel connection build a preview of the website. I
  did not set this up, and this run was not meant to deploy anything. It can be switched off in
  Vercel.
