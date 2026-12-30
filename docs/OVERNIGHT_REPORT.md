# CloudSpartanX Overnight Report (Phases 7 to 14)

Built in two overnight runs on 28 December 2026, reviewed and repaired on 29 December 2026.
The first version of this report said DONE for parts that were not finished. This is the real state.

| Phase | Real state | Works now | Still to build |
| --- | --- | --- | --- |
| 7 Inventory, findings, risk | Works on simulated AWS | Snapshot with findings, comparison, states, risk score, database, API, upload command | A run on real AWS |
| 8 Dependency map | Works on simulated AWS | Map and impact for networks, servers, databases, functions | Roles behind servers, load balancers, links from the Terraform code |
| 9 Guard rules | Works on simulated AWS | Rules in plain English, 13 rule types, questions, saving and switching in the API, alerts, comparison and replay | A run with a real AI model, the example export for Phase 11 |
| 10 Change agent, cost | Works on Terraform code | `change`, `cost`, `ask` and `mcp` commands, capacity rules in the check, prices of `us-east-1` | A run with a real AI model, more regions, servers in modules |
| 11 Own small model | Preparation done | Training and test sentences, scorer, training script and notebook | Training and all model results (NOT RUN) |
| 12 Approval and drift | Works locally, nothing is applied | Approvals in database, API and commands, check before use, Trusted after a later scan, drift, signed messages | A run on real AWS |
| 13 Website | Works with a local API | Eight pages that read the API, or show real saved answers as example data | A place on the internet for the API |
| 14 Release | Preparation only | Check of the building blocks, documents | A check of the whole product, backup test, release |

All parts are in the branch `feature/phase-14`, because every branch was built on the one before it.
