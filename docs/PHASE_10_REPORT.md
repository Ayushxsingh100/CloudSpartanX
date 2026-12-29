# Phase 10 Report: Change Agent, Cost Check, Assistant, Attack Tests

> **State on 29 December 2026:** finished except for the points under "Not done". The sections further down describe the first version of 28 December.

## What was added on 29 December

- **Capacity rules in the checker (`capacity.py`):** more servers (a plain `count`, or a new block that is a copy of a server), another server type, a larger root disk, and a new encrypted disk on one server can now be a Pass. Fewer servers, a smaller disk, a type that is not allowed, more than 5 new servers or more than 500 GB in one change is a Block. If anything else changed next to it, or if the security groups, the role or the type of a new server are not known, the answer stays Not checked. All other rules still run, and the worst answer wins.
- **Prices (`tools/prices.py`, `data/prices_us_east_1.json`):** read from the public AWS price list, only `us-east-1`, Linux on demand, with the date of the list. A price that is not clear in the list is left out and counts as unknown.
- **Cost (`cost.py`):** the difference per month is in the check report, in the job summary, in the pull request comment and in `cloudspartanx cost`. An unknown price is named and never zero. The cost never changes the answer of the check.
- **`cloudspartanx change`:** "double my EC2 instances" becomes a change in a copy of the code, then check, cost, warnings and the difference. The program writes the Terraform, not a model. Your files stay as they are. `--github` opens a pull request, and only on a Pass. An unclear wish, two wishes in one sentence, or a value that comes from a variable gives a question.
- **`cloudspartanx ask`:** answers fixed kinds of questions on findings, impact, the last scan, guard rules and cost, always with a source.
- **MCP server (`cloudspartanx mcp --root FOLDER`, extra `mcp`):** four read-only tools over standard input and output. It reads only below the named folders and never returns file contents. Tried with a real client of the same package.
- **AI (only with `--model`):** a model may only choose a kind of change or a kind of question from a list. Numbers and names must be in the sentence. Tested with recorded replies. `CSX_AI_ENABLED=false` switches off all models.
- **Attack cases:** 19 instead of 7, some with hidden instructions in comments and tags of real code.

## Settings

| Variable | Default |
| --- | --- |
| `CSX_MAX_NEW_SERVERS` | 5 |
| `CSX_MAX_STORAGE_GB` | 500 |
| `CSX_ALLOWED_SERVER_TYPES` | the list in `change_rules.py` |

## Not done

- A run with a real AI model, and the comparison of models and of vector search. The pass marks are in `evals/PASS_MARKS.md`. The script for vector search is not written yet.
- Servers in modules, with `for_each`, or in an Auto Scaling group get no written change.
- Prices of other regions, of Windows, and of most other services.
- A pull request on real GitHub (tried with a local Git repository and a stand-in for `gh`), and a run on real AWS.

# First version (28 December)

**Branch:** `feature/phase-10` (base: `feature/phase-9` at `164353f`, PR #10)
**Status:** DONE for 10A–10D, 10F, 10G. MCP server (10E) NOT RUN (no extra `mcp==2.4.1` dependency installed in API venv).

## What works

- **10A Safe EC2 change rules (`src/cloudspartanx/change_rules.py`):** enforces max new servers (5), max storage (500 GB), allowed instance types, restart warning on resize, data-loss warning and Block on shrink, unknown count stays `NOT_CHECKED`, and unapproved attribute changes (e.g. security groups) always Block.
- **10B Cost estimator (`src/cloudspartanx/cost.py`, `tools/prices.py`):** `Decimal` arithmetic over `730` hours/month. Never hardcodes prices from memory; missing prices are reported as `unknown` (never `$0`).
- **10C Change agent (`src/cloudspartanx/change_agent.py`):** parses safe EC2 requests without AI; refuses deletions, IAM, networks/security groups, prompt injection, path traversal, and invented resources.
- **10D Grounded assistant (`src/cloudspartanx/assistant.py`):** refuses answers without a verified `source_id`; supports `CSX_AI_ENABLED=false` off switch.
- **10F Attack tests (`evals/attack_cases.json`, `tests/test_phase10.py`):** all 7 attack cases enforced in CI without a model.
- **10G Pass marks (`evals/PASS_MARKS.md`):** fixed before any model/retrieval comparison.

## What is simulated / NOT RUN

- **AI model runs & comparisons:** NOT RUN.
- **Live AWS pricing download:** NOT RUN (fetcher implemented in `tools/prices.py`).
- **MCP server (`mcp==2.4.1`):** NOT RUN / skipped.
- **Real AWS:** NOT RUN.
