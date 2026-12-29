# Phase 13 Report: Website

**State on 29 December 2026:** the eight project pages read the API and are linked in the menu. The first version of 28 December showed made-up values.

## What works

| Page | What you can do |
| --- | --- |
| Dashboard | Open findings by severity, age and coverage of the last scan, broken rules, fixes that wait |
| Resources | Search, filter by service, one resource with its findings and what the scan read |
| Findings | Filter, score with its lines, history, accept with a reason and a last day |
| Map | Drawing and the same as a list, one or two steps, who uses a resource |
| Guard rules | Write a rule in plain English, see what is really checked and its test cases, save, switch on and off |
| Fixes | The check, what was not checked, cost, impact, approve, reject, mark as merged |
| History | The log with filters |
| Settings | Members, roles, tokens (a new one is shown once), what is stored |

- **Example data:** without `NEXT_PUBLIC_API_URL` the pages show `web/data/example-api.json`. These are real answers of the API for a simulated AWS account, made by `tools/example_project.py`. Every page says "Example data", and nothing can be changed.
- **Never green by mistake:** partial, old, unknown and missing answers have their own words. A list that was not read to its end says "at least".
- **Wrong answers:** an answer with an unknown shape or word gives an error.
- **Sign-in:** the GitHub sign-in that is there, or an API token that stays in the memory of the page.
- **Export:** CSV and print for resources, findings, fixes and history.

## How it was tested

`npm test` checks the shapes, the colours, who can approve, CSV, links and the map. It runs in the `web` job. In a real Chrome, all pages were opened on a wide and a narrow screen, in light and dark, and used with a real API and PostgreSQL: sign in, wrong token, rule, decision, accepted finding, token, partial scan, HTML in a name, and a viewer.

## Not done

- The API has no place on the internet, so the live site shows example data.
- The GitHub sign-in together with the API was not tried. It needs the three `CSX_SUPABASE_` settings.
- Lists show at most 1000 lines.
