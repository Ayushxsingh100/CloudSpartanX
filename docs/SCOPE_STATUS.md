# What is finished, and the proof

"Done" means: built, tested by the named tests, and on `main` or in this pull request. Everything about AWS was tried on simulated AWS only.

| Phase | State | Proof |
| --- | --- | --- |
| 1 Scan, match, fix, check, pull request, second scan | Done | `tests/test_loop.py`, `tools/release_check.py` |
| 2 Modules, S3 and IAM rules | Done | `tests/test_modules.py`, `tests/test_rules.py` |
| 3 Notes for the AI, website, demo | Done | `tests/test_phase3.py`, [AI_RESULTS.md](AI_RESULTS.md) |
| 4 GitHub Action, real AWS mode, trial on public code | Done. The real AWS mode was not tried on real AWS | `tests/test_action.py`, `tests/test_aws_mode.py`, [TRIAL.md](TRIAL.md) |
| 5 Explanations, planned scans, alerts, S3 fixes by rule | Done. New AI runs are open | `tests/test_explain.py`, `tests/test_actions_chain.py` |
| 6 API, database, Docker | Done | `tests/api/test_api_phase6.py`, `tools/compose_smoke.py` |
| 7 Snapshots, findings, risk | Done | `tests/test_phase7.py`, `tests/api/test_api_phase7.py` |
| 8 Dependency map | Done | `tests/test_phase8.py` |
| 9 Guard rules in plain English | Done. The optional AI reader was not tried with a real model | `tests/test_guard_words.py`, `tests/api/test_api_guard.py` |
| 10 Change with a sentence, cost, assistant, MCP | Done. The optional AI reader was not tried with a real model | `tests/test_change_command.py` |
| 11 Own small model | Preparation done. Training and scores are open | `tests/test_phase11.py`, [MODEL_CARD.md](MODEL_CARD.md) |
| 12 Approvals, drift, messages | Done. Applying a change to AWS is not built, on purpose | `tests/api/test_api_phase12.py`, `tests/test_drift_and_code.py` |
| 13 Website with real data | Done. The API has no place on the internet yet | `npm test` in `web/` |
| 14 Release preparation | Done. The release itself is open | `tests/test_phase14.py`, `tests/api/test_api_phase14.py`, [RELEASE_CHECK.md](RELEASE_CHECK.md) |

Known limits that stay in 1.0: many real folders are "Not checked", one AWS region in one scan, prices of `us-east-1` only, no servers inside modules in `change`, no roles or load balancers in the dependency map.
