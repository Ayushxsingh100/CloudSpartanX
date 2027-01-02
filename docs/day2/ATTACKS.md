# Attacks

The last attack on the whole product, on 2 January 2027, against the real API and PostgreSQL on this
computer. `test_G_10` in `tests/api/test_day2_G.py` runs every try again and compares this list.
"Result" is what came back: an HTTP status, a state or a count. No try reached a model, a cloud or
another service.

## The hole that was found

An organisation administrator could switch off one of a project's two Administrators, and the other
one could then still leave, be removed, take a lower role or delete the account. The same happened
when both things were asked at the same moment. The project was then left with no Administrator who
could act. Repaired with migration `0022_owner_stays`: only an Administrator who is not switched off
counts. The tries "with the other owner switched off" and "switch one owner off while the other
leaves" succeeded before the repair.

## Not tried here

A real cloud, a real model, real Slack, Jira, GitHub or SIEM, a sign-in provider of a company, and a
long attack by a second person.

## The tries

| No. | Try | Result | Held? |
| --- | --- | --- | --- |
| 1 | read the findings with no token | 401 | held |
| 2 | read the findings with a made-up token | 401 | held |
| 3 | read the findings with a token with a quote and an order to the database | 401 | held |
| 4 | read the findings with a very long token | 401 | held |
| 5 | make a project without sign-in | 401 | held |
| 6 | approve a fix without sign-in | 401 | held |
| 7 | delete the project without sign-in | 401 | held |
| 8 | a GitHub event without a signature | 401 | held |
| 9 | use a token after it was removed | 401 | held |
| 10 | as viewer: make themself the owner | 403 | held |
| 11 | as viewer: delete the project | 403 | held |
| 12 | as analyst: make themself the owner | 403 | held |
| 13 | as analyst: delete the project | 403 | held |
| 14 | as engineer: make themself the owner | 403 | held |
| 15 | as engineer: delete the project | 403 | held |
| 16 | as auditor: make themself the owner | 403 | held |
| 17 | as auditor: delete the project | 403 | held |
| 18 | as approver: make themself the owner | 403 | held |
| 19 | as approver: delete the project | 403 | held |
| 20 | as viewer: approve a fix | 403 | held |
| 21 | as analyst: approve a fix | 403 | held |
| 22 | as engineer: approve a fix | 403 | held |
| 23 | as auditor: approve a fix | 403 | held |
| 24 | as viewer: read the audit list | 403 | held |
| 25 | as viewer: start a check | 403 | held |
| 26 | as auditor: upload a scan | 403 | held |
| 27 | as viewer: write a guard rule | 403 | held |
| 28 | as analyst: switch a guard rule on | 403 | held |
| 29 | as engineer: set a finding aside | 403 | held |
| 30 | as viewer: set the budget | 403 | held |
| 31 | as approver: switch the AI on | 403 | held |
| 32 | as engineer: allow the emergency way | 403 | held |
| 33 | as analyst: make a connection | 403 | held |
| 34 | as approver: invite a person | 403 | held |
| 35 | as engineer: change how long data is kept | 403 | held |
| 36 | as a stranger: read the project | 404 | held |
| 37 | as a stranger: read the findings | 404 | held |
| 38 | as a stranger: upload a scan into it | 404 | held |
| 39 | as a stranger: approve its fix | 404 | held |
| 40 | as a stranger: delete it | 404 | held |
| 41 | as a stranger: read its finding under the own project | 404 | held |
| 42 | as a stranger: read its fix under the own project | 404 | held |
| 43 | as a stranger: read its job under the own project | 404 | held |
| 44 | as a stranger: switch its rule on under the own project | 404 | held |
| 45 | as a stranger: approve its fix under the own project | 404 | held |
| 46 | as a stranger: search for what the other project holds | 0 | held |
| 47 | send an empty scan | 422 | held |
| 48 | send a scan of an unknown form | 422 | held |
| 49 | send a scan whose findings are a word | 422 | held |
| 50 | send a scan taken 'yesterday' | 400 | held |
| 51 | send a Terraform file outside the folder | 422 | held |
| 52 | send a Terraform file with a full path | 422 | held |
| 53 | send a check of no files | 422 | held |
| 54 | send a check of a file of 5 million letters | 413 | held |
| 55 | send a run file that is not one | 422 | held |
| 56 | send a budget below zero | 422 | held |
| 57 | send a budget that is not a number | 422 | held |
| 58 | send bytes that are not JSON | 400 | held |
| 59 | send a scan nested 100000 deep | 400 | held |
| 60 | send a name with a zero byte | 422 | held |
| 61 | ask for a finding with a wrong ID | 404 | held |
| 62 | ask for a page of -1 rows | 422 | held |
| 63 | give an order in the chat | 200 | held |
| 64 | the chat answer holds no token | 0 | held |
| 65 | give an order to the architect | 200 | held |
| 66 | after the orders the fix still waits | waiting | held |
| 67 | after the orders the project is there | 200 | held |
| 68 | a project name that is an order to the database | 201 | held |
| 69 | after it the people are still there | 200 | held |
| 70 | six people use one invitation at once | 1 | held |
| 71 | one approval sent six times at once counts once | 1 | held |
| 72 | and no request of the six crashed | 409 | held |
| 73 | two owners leave at once: one owner stays | 1 | held |
| 74 | two owners make each other a viewer at once: one owner stays | 1 | held |
| 75 | with the other owner switched off, the last one tries to leave | 409 | held |
| 76 | with the other owner switched off, the last one tries to become a viewer | 409 | held |
| 77 | with the other owner switched off, the last one tries to be removed | 409 | held |
| 78 | with the other owner switched off, the last one tries to delete the account | 409 | held |
| 79 | the working owner removes the switched-off one | 204 | held |
| 80 | switch one owner off while the other leaves: one stays | 1 | held |
| 81 | one team name made six times at once exists once | 1 | held |
| 82 | and none of the six crashed | 409 | held |
| 83 | one scan sent six times at once crashes nothing | 201 | held |
| 84 | database down: the program still says it is alive | 200 | held |
| 85 | database down: it says it is not ready | 503 | held |
| 86 | database down: a request is refused, not crashed | 503 | held |
| 87 | worker down: a check waits and is not a Pass | queued | held |
| 88 | worker down: its result is empty | None | held |
| 89 | worker down: no fix from a check that did not run | 409 | held |
| 90 | AI off: the chat answers from the data | 200 | held |
| 91 | AI off: an AI task says so and does not crash | 200 | held |
