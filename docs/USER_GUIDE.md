# CloudSpartanX User Guide

## One story: from the first start to Trusted

You see the whole way once: find a problem, repair the code, approve the repair, and prove with a
new scan that the problem is gone. You need no AWS account: the AWS in this story is simulated. A
test runs these commands word by word.

Install it once (Python 3.12), in the folder of the repository:

```text
python -m pip install -e ./engine
python -m pip install -e ".[fake,api]"
python -m pip install pixeltable-pgserver==0.7.2
```

**Window 1.** Start the product. Leave this window open.

```powershell
python tools/try_locally.py
```

It shows an API token and the ID of your first project, then `Ready.`

**Window 2.** Run the next commands here. Put your own values where you see `<...>`.

1. Say where the API is and who you are.

```powershell
$env:CSX_API_URL = "http://127.0.0.1:8000"
$env:CSX_API_TOKEN = "<token>"
```

2. Scan the simulated AWS account that is built from the demo code, and upload the result.

```powershell
cloudspartanx scan --fake --code demo/terraform --snapshot-out .cloudspartanx/before.json
cloudspartanx upload --project <project> --snapshot .cloudspartanx/before.json
```

The upload lists the open problems. One says `SSH_OPEN_TO_INTERNET`: anybody can try to sign in to
your server. Its ID is `<finding>` in the next step.

3. The folder `demo/terraform-repaired` holds the repaired code. Let the
server check the change and ask for its approval.

```powershell
cloudspartanx approval request --project <project> --old demo/terraform --new demo/terraform-repaired --resource aws_security_group_rule.app_ssh_public --kind close_ssh --finding <finding>
```

Only a change with the check result Pass is registered. The answer shows the ID of the change
(`<fix>`) and its version (`<version>`).

4. Approve exactly this version. With more than one member, another person must approve.

```powershell
cloudspartanx approval approve --project <project> --id <fix> --version <version> --reason "SSH must not be open to everybody"
```

5. Right before you apply the change, ask if exactly this code is approved. Then apply it in your
own way (the product never changes a cloud) and say that it is done.

```powershell
cloudspartanx approval verify --project <project> --id <fix> --old demo/terraform --new demo/terraform-repaired
cloudspartanx approval merged --project <project> --id <fix>
```

6. Scan again. Here the scan reads the simulated account that is built from the repaired code.

```powershell
cloudspartanx scan --fake --code demo/terraform-repaired --snapshot-out .cloudspartanx/after.json
cloudspartanx upload --project <project> --snapshot .cloudspartanx/after.json
cloudspartanx approval list --project <project>
```

The problem is no longer in the list, and the change is `trusted`. Nothing but a complete, later
scan can say that.

When you are done, press Ctrl+C in window 1. Then stop the database:

```text
python tools/local_db.py stop
```

## Where to begin

```powershell
cloudspartanx start
```

It asks a few questions (which cloud, whether it may read it, your Terraform folder, terminal or
website) and shows your next three commands. It changes nothing and needs no account.

In the website, the example has a short tour from a problem to the proof. It works with the
keyboard and on a phone, and "Close the tour" keeps it closed in that browser.

## The whole product once

```powershell
python -m pip install pixeltable-pgserver==0.7.2
python tools/release_check.py
```

One line per step: the commands on your computer first, then the service (sign-in, teams, three
clouds, chat, connections, money, reports, monitoring, restore). All clouds are simulated. It starts
its own database in a temporary folder and removes it.

## Local checks (no AWS account needed)

```powershell
# Compare two Terraform folders
cloudspartanx check --old path\to\old --new path\to\new

# Full simulated demo loop
cloudspartanx demo

# Compare two snapshot files
cloudspartanx snapshot diff --old snap1.json --new snap2.json

# Filter findings from a JSON file
cloudspartanx findings --file findings.json --severity High

# Make a snapshot file with its findings (simulated AWS)
cloudspartanx scan --code terraform --fake --snapshot-out snap.json

# Check reverse impact of changing a resource
cloudspartanx impact --snapshot snap.json --resource <resource_key>

# Evaluate a guard policy YAML against a snapshot
cloudspartanx guard check --snapshot snap.json --policy policy.yaml
```

### What `check` can read

`check` also reads these, which gave `Not checked` before:

- another block or an output that uses a whole set of
  `aws_vpc_security_group_ingress_rule` resources made with `for_each` or `count`;
- an unchanged `aws_vpc_security_group_rules_exclusive` block;
- `aws_default_security_group`, judged like any security group.

A value that is not known stays `Not checked`. No rule judges outbound (`egress`) traffic, so an
unknown number of outbound rules does not change the result.

### Which changes may be a Pass

On a resource of the 9 types of the engine that was there before, only these changes may be a Pass:

| Resource | Changes that may be a Pass |
|---|---|
| Server (`aws_instance`) | `count`, `instance_type`, `root_block_device`, security groups |
| Database (`aws_db_instance`) | `publicly_accessible`, `backup_retention_period`, `deletion_protection`, security groups |
| Security group and rule | the rules themselves (`ingress`, `egress`, ports, sources) |
| All 9 types | `tags` |

Everything else is `Not checked` or `Block`, for example `engine`, `port` and `identifier` of a
database, and `private_ip`, `subnet_id` and `associate_public_ip_address` of a server. The answer
says when AWS would replace the resource.

A change of security groups is a Pass only when every group before and after is written in the
code, all their rules are known, and the new groups let in nobody who was not let in before. Else
the answer names the new ports and sources.

Known limits: outbound (`egress`) rules are not judged. A change that only removes or renames a
block is judged by the four rules and the arguments that no rule reads.

## The whole AWS account

Try it first with the simulated AWS (`--fake`). No AWS account and no AWS login are used.

```powershell
# Two regions, one "scan set": a folder with scan-set.json and one snapshot for each region
cloudspartanx scan --fake --region us-east-1 --region eu-west-1 --out myscan
# Every region of the account. A region that is switched off is listed as "off".
cloudspartanx scan --fake --all-regions --out myscan

# The other commands take the whole set
cloudspartanx findings --scan-set myscan
cloudspartanx ask "how old is the last scan" --scan-set myscan
cloudspartanx impact --scan-set myscan --resource <ID, name or key>
cloudspartanx guard check --scan-set myscan --policy policy.yaml
cloudspartanx snapshot diff --old myscan --new another-scan
cloudspartanx guardian --scan-set myscan
cloudspartanx upload --project <project-id> --scan-set myscan
```

If any account or region could not be read, every total says `at least`, and the command says
which part is missing. A part that was not read is never counted as clean.

Snapshots keep the tags `Owner`, `Environment`, `Project` and `ExpiresOn`. Use `--tags` to keep
another list. An account number is always hidden, and only the last 4 digits are shown.

### More than one account

1. `cloudspartanx connect new-id` prints a random external ID. Keep it in an environment
   variable, not in a file.
2. `cloudspartanx connect template --trusted-account <12 digits> --out role.json` writes a
   CloudFormation template for a role that can only read. A person creates the role in AWS.
3. Write `connections.toml`:

```toml
[[connections]]
name = "prod"
role_arn = "arn:aws:iam::111111111111:role/CloudSpartanXReadOnly"
external_id_env = "CSX_EXTERNAL_ID"
regions = ["us-east-1", "eu-west-1"]
```

4. `cloudspartanx connect check` tries every read that a scan uses.
5. `cloudspartanx scan --aws --connections connections.toml --out myscan` scans all of them.

`ready` means that the reads worked. A note such as `2 reads were not tested` means that there
was no resource to try them on.

## Guard rules in plain English

```powershell
# What would this sentence check? Nothing is saved.
cloudspartanx guard explain --rule "No GPU server may run longer than 6 hours" --snapshot snap.json

# The same, and add the proven rule to a file
cloudspartanx guard explain --rule "No database may be public" --severity High --out guard-rules.json

# Which rules find nothing, the same, or partly the same?
cloudspartanx guard compare --rules guard-rules.json --snapshot snap.json

# What would the rules have found in older snapshots?
cloudspartanx guard replay --rules guard-rules.json --snapshot old1.json old2.json

# Run the rules with a scan
cloudspartanx scan --code terraform --fake --guard-rules guard-rules.json
```

Always read the line "It checks this". It is made from the rule itself. If your sentence is not clear, you get a question and no rule. Tags and regions work only with the sentence forms in "The guard that stays awake". A scan cannot check prices or how much something is used.

## The guard that stays awake

```powershell
# Six ready rules. Without --out they are only shown. Nothing runs until you watch with the file.
cloudspartanx guard starter --out starter.json --timezone Asia/Kolkata

# Your own rule
cloudspartanx guard explain --rule "no server may run longer than 6 hours" --out rules.json

# One round with simulated AWS. --fake and --aws: give exactly one.
cloudspartanx watch --once --fake --rules rules.json --data watch-data

# A round every 15 minutes until you press Ctrl+C
cloudspartanx watch --aws --profile my-profile --rules rules.json --data watch-data --every 15m

# What is open, and how useful is each rule?
cloudspartanx watch status --data watch-data
cloudspartanx guard score --data watch-data --rules rules.json
```

- `--region` can be repeated. `--aws --connections connections.toml` watches all accounts in the file.
- An hour rule warns once at 75% of the limit (`--warn-at 50` changes it) and alerts once at the limit.
- A problem is "solved" only after a complete read. After 3 rounds without one you get "guard cannot see", and "guard sees again" afterwards.
- Run one watcher for one data folder. A second one is refused.
- Snapshots are kept for 90 days. With less than 14 days of history, `guard score` says `too early`.

Silence one rule for one resource for at most 30 days. The end needs a time zone:

```powershell
cloudspartanx watch snooze --data watch-data --rule server-max-6h --resource i-0123456789abcdef0 --until 2027-01-05T18:00:00+05:30 --reason "load test"
```

### Where messages go

Without a setting, messages are printed. Set the environment variables of the channels you want:

| Channel | Settings |
|---|---|
| Telegram | `CSX_TELEGRAM_BOT_TOKEN`, `CSX_TELEGRAM_CHAT_ID` |
| Slack | `CSX_SLACK_WEBHOOK_URL` |
| Signed webhook | `CSX_WEBHOOK_URL`, `CSX_WEBHOOK_SECRET` |
| Email | `CSX_SMTP_HOST`, `CSX_SMTP_TO`; also `CSX_SMTP_PORT`, `CSX_SMTP_USER`, `CSX_SMTP_PASS`, `CSX_SMTP_FROM` |

`cloudspartanx watch test-message --text "hello"` tries them. Resource names are sent only with `--include-names`. A message that fails is tried at most 5 times, with longer waits.

For a test server on your own computer, set `CSX_NOTIFY_ALLOW_LOCAL=1`; `CSX_TELEGRAM_API_URL` then names a local Telegram stand-in.

### Sentences about time, tags and regions

```text
flag servers running at night in Europe/Berlin
flag servers without an Owner tag
flag servers whose ExpiresOn date has passed
flag servers outside eu-west-1
flag non-production servers running longer than 6 hours
```

A missing tag, a date that cannot be read and tags that were not read are three different answers.

## The money guard

The money commands read saved data. Nothing in AWS is changed. `--data` is the folder of `watch`; `--scan-set` is the folder of a scan.

```powershell
# Get some data with simulated AWS
cloudspartanx watch --once --fake --data watch-data
cloudspartanx scan --fake --out myscan

cloudspartanx money today --data watch-data
cloudspartanx money today --scan-set myscan
cloudspartanx money emergency --data watch-data
cloudspartanx money history --data watch-data
cloudspartanx money forecast --data watch-data
```

`history`, `forecast`, `why` and `whatif` need data over time, so leave `watch` running. A time without data is shown as unknown time. A forecast needs 3 complete days (UTC).

```powershell
# Why did 3 March cost more or less than 1 March? Both days need data.
cloudspartanx money why --data watch-data --from 2026-03-03 --to 2026-03-03 --against 2026-03-01 --until 2026-03-01 --out offered.json

# What would other hour limits have saved? rules.json holds a rule about running hours.
cloudspartanx money whatif --data watch-data --rule rules.json --hours 4,6,12,24
```

- Prices are for `us-east-1`, `us-west-2`, `eu-west-1`, `eu-central-1` and `ap-south-1`. Another region is unknown.
- "at least" means that something could not be priced or read. It is listed by name.
- `money emergency` may print a stop command for you to run yourself. Databases, production servers and resources with unread tags get "check first" and no command.
- Every amount is an estimate, without traffic, taxes and discounts.

A settings file sets a budget and, if you like, a second currency with its rate and date:

```json
{"budget_month_usd": "50", "currency": {"code": "INR", "per_usd": "83", "date": "2026-12-31"}}
```

Give it to any money command with `--settings settings.json`. With `watch --settings settings.json` you get "forecast over budget" once a month and "one day used more than 20%" once a day.

### The real bill (opt-in, AWS charges $0.01)

```text
cloudspartanx money bill --use-cost-explorer --profile my-profile
```

It asks you to type `yes`, makes one request, and refuses a second one on the same day. It needs the permission `ce:GetCostAndUsage`, which no other command uses. See `docs/AWS_SETUP.md`.

## Guardian and architect

```powershell
# Checks over security, waste and settings
cloudspartanx guardian --scan-set myscan

# Habits in the data of watch: weekends, nights, forgotten and only growing
cloudspartanx guardian habits --data watch-data --settings settings.json --out habit-rules.json

# Three points for this week, and how many more there are
cloudspartanx guardian weekly --data watch-data

# Which setup fits, and what does it cost in that region?
cloudspartanx architect --request "a web app with a postgres database in us-east-1 for $100"
```

- A check whose data was not read says "Not checked".
- `settings.json` may hold `{"timezone": "Asia/Kolkata"}`. Without it, habits use UTC.
- A point that the weekly list has shown three times goes down the list.
- `watch` sends a database, bucket or disk copy that becomes public in the same round. With `--rules`, data that was public already at the first round is shown as a note only; `guardian` lists it.
- The architect uses no AI and writes no Terraform. A part without a price is named and the total says "at least". A need that no setup meets is said.
- Public disk copies need two optional permissions; see `docs/AWS_SETUP.md`.

## Repair findings

`fix-findings` writes the repair into a copy of your Terraform, checks it, and opens a pull
request only when the check says Pass. Nothing is applied to AWS.

```
cloudspartanx scan --fake --code infra --findings-out findings.json --data .csx-data
cloudspartanx fix-findings --findings findings.json --code infra --data .csx-data --repo-root .
```

Add `--dry-run --out out` to only write the change (`out/<finding>/patch.diff`) and the pull
request text. A run makes at most 3 fixes; `--limit` takes 1 to 10.

It repairs: a public database, database backups (7 days), database delete protection, KMS key
rotation, default encryption of a bucket, a switched-off trail, and an open port
(`--allowed-range 10.1.0.0/16` says who may still use it). SSH and public buckets work as before:
they also need the pinned Terraform program on your computer and the AWS provider in a local
folder (`--mirror <folder>` with hashicorp/aws 6.53.0), and without them the run shows
`Failed: RunnerError`, or only the count for a public or unknown repository.

It writes a plan for a person, and no pull request, for: encryption of an existing database or
disk, IAM and Lambda access rules, flow logs, values from variables, modules, `count` or
`for_each`, and a port when you give no range.

The pull request text names the risk, for example a restart or people who lose access.

A limit: while the same folder still has a public database or SSH open to the internet, the check
blocks every other change there. Repair that one first.

### The states of a finding

```
cloudspartanx findings --data .csx-data
cloudspartanx findings --data .csx-data --acknowledge 3f9a1c22b0de
cloudspartanx findings --data .csx-data --approve-fix 3f9a1c22b0de --by ann
cloudspartanx findings --data .csx-data --refuse-fix 3f9a1c22b0de
cloudspartanx findings --data .csx-data --scan-set .cloudspartanx/scan-set
```

- `open`: found, nothing done yet.
- `acknowledged`: you have seen it. It stays in the list.
- `in_repair`: `fix-findings --data` made a fix. A newer fix replaces it and ends its approval.
  A refused fix, or one older than 14 days, makes the finding `open` again.
- `fixed`: only after a later scan that read everything the finding needs. A refused read changes
  nothing. A finding that comes back is `reopened`.

`check` itself now passes each of these safe changes when nothing else changed, and blocks the
opposite one. When a value was not written before, it uses the default in the AWS provider
documentation.

## Change servers with a sentence

```powershell
# Shows the change, the check, the cost and the warnings. Your files stay as they are.
cloudspartanx change --code terraform --request "double my EC2 instances"

# The same, and open a pull request if the check says Pass
cloudspartanx change --code terraform --request "add 2 servers to web" --github

# What does this code cost per month?
cloudspartanx cost --code terraform
```

You can ask for more servers, another server type, a larger main disk or one more disk. One sentence is one change. If it is not clear, you get a question. The cost is an estimate for `us-east-1`. Traffic, public IP addresses, backups and taxes are not in it.

A higher limit than 5 new servers or 500 GB needs `CSX_MAX_NEW_SERVERS` or `CSX_MAX_STORAGE_GB`. Other server types need `CSX_ALLOWED_SERVER_TYPES`.

A server inside a module of your repository also works. Its name is then like
`module.web.aws_instance.app`. The program changes the value where it is written: in the `module`
block that calls the module, or in the `default` of the module's variable. It asks, and changes
nothing, when two places use the same module, when the module block has `count` or `for_each`, or
when the value comes from outside (a variable of your top folder).

## Where is this resource in the code?

```powershell
# Every resource of the state file, with its file and line
cloudspartanx impact --state terraform.tfstate --code terraform

# What depends on one resource, and where each of them is written
cloudspartanx impact --snapshot snap.json --resource <resource_key> --state terraform.tfstate --code terraform
```

From the state file the program takes only addresses, types and IDs, and it prints no value of it.
`not in the code` means that no block in this folder or its modules writes the resource.
`Not checked` means that it cannot be said: two addresses have the same ID, or the code of a module
is not in the repository. The state file stays on your computer.

## Find changes made outside Terraform

```powershell
cloudspartanx drift --snapshot snap.json --state terraform.tfstate

# Keep the drift as findings and upload it
cloudspartanx drift --snapshot snap.json --state terraform.tfstate --save snap-drift.json
cloudspartanx upload --project <project> --snapshot snap-drift.json
```

It changes nothing, neither in AWS nor in the state file. A read that failed gives "unknown" and never "gone". For approvals, see `docs/API.md`.

## Ask questions

```powershell
cloudspartanx ask "how many high findings are there" --snapshot snap.json
cloudspartanx ask "what depends on sg-0123456789" --snapshot snap.json
cloudspartanx ask "which guard rules are broken" --snapshot snap.json --guard-rules guard-rules.json
```

## AI tasks, chat and search

```
cloudspartanx ai tasks
cloudspartanx ai search "what does an m5.large cost in Mumbai"
cloudspartanx ai search --measure evals/search.json
cloudspartanx eval compare evals/results/A.json evals/results/B.json
```

`ai tasks` lists the eight tasks. No other task can run. `ai search` finds the notes, the price
tables and the notes about lines of an AWS bill, each with its date. `eval compare` shows two
result files of the same cases side by side, and refuses two files with different cases. The
last two commands use files of the repository, so run them in its folder.

With the API, a task is `POST /v1/projects/{id}/ai/tasks/{task}` and a question is
`POST /v1/projects/{id}/chat` with `{"question": "what depends on vpc-1"}`. The program writes the
answer from the stored facts, with the ID of its sources. It works with AI off.

The chat only reads. "warn me when a server runs at night" gives a draft of a rule that is off.
"add 2 servers to web" gives the `change` command that you run yourself. A wish to delete, open or
switch off something is refused. A talk is visible only to you, you can delete it, and it ends
after 30 days.

### A model that adds words

No model is asked until you set one. The model runs next to the worker on your own computer
(Ollama), and the AI worker is a separate process with its own database role:

```
CSX_AI_MODEL=<model name>          # also set it for the API
CSX_DATABASE_URL=postgresql://csx_ai:<password>@127.0.0.1:5432/cloudspartanx
python -m cloudspartanx_api.ai_worker
```

Its text is read at `GET /v1/projects/{id}/ai/runs/{run_id}` and is marked "Written by AI, may
contain mistakes". A check throws it away when it claims something is safe or approved, gives
advice to delete or open something, holds a link or a secret, or names something that is not in
the facts. `CSX_AI_CHECK_MODEL` names a second model that can only refuse.
`CSX_AI_SETTINGS` names a JSON file with limits and prices:
`{"limits": {"requests_per_day": 100}, "prices": {"<model>": {"input_usd_per_1k": "0.001",
"output_usd_per_1k": "0.002"}}}`. A model without a price has an unknown cost. Owners switch AI off
with `PUT /v1/projects/{id}/ai/switch` `{"task": "*", "on": false}`.

A real model was NOT RUN for this: the tests use a local server that acts like Ollama.

## People, roles and approvals

This part is for the API and the website. The commands on your own computer need no sign-in.

| Role | Read | Audit log | Upload, check, register a fix | Suppress, write guard rules | Switch rules, approve | Members and settings |
| --- | --- | --- | --- | --- | --- | --- |
| Administrator (`owner`) | yes | yes | yes | yes | yes | yes |
| `approver` | yes | yes | yes | yes | yes | no |
| `engineer` | yes | no | yes | no | no | no |
| `analyst` | yes | no | no | yes | no | no |
| `auditor` | yes | yes | no | no | no | no |
| `viewer` | yes | no | no | no | no | no |
| `automation` (programs only) | yes | no | yes | no | no | no |

- A project belongs to an organisation. A team of the organisation can get a role in projects. A
  person has the rights of their own role and of all their teams together.
- A new person joins with an invitation code. It is shown once, works once and ends after 7 days.
  The program sends no message: you give the code to the person yourself.
- A project always keeps one Administrator.
- Every fix belongs to an environment: development, test, staging or production. What nobody
  said counts as production.
- For each environment an Administrator sets how many approvals a fix needs (1 to 3, by
  different people), who may approve, times when nothing may be approved, and whether a scan of
  the last 24 hours is needed. A new rule also counts for fixes that wait.
- An approver can ask for changes or pass the decision to another person. Nobody approves their
  own change, unless the project has one member only.
- Automatic approval is off. It can be switched on for changes of tags or descriptions only,
  with a limit per day, never for production, databases, or anything that opens or deletes.
- The emergency path is off. It can replace missing approvals, never a Block or a Not checked. It
  needs a reason, is marked everywhere, and another person must look within 24 hours.

The requests are in `docs/API.md`.

## Findings of other tools, and tables

`findings import` takes a SARIF 2.1.0 file or a file in the AWS Security Hub format. These findings
keep the name of the other tool, are not mixed with our checks and never make a Pass.

```powershell
cloudspartanx findings import report.sarif --data .\data
cloudspartanx findings --data .\data

# The file holds everything that tool found: what is no longer in it is solved
cloudspartanx findings import report.sarif --data .\data --complete
```

`export-data` writes findings, resources and costs of a scan as CSV and Parquet. An unknown cost is
empty, never 0. Parquet needs `pip install -e ".[export]"`.

```powershell
cloudspartanx export-data --snapshot snap.json --out .\tables
cloudspartanx export-data --snapshot snap.json --out .\tables --format csv
```

## Connections to other tools

With the API, an Administrator connects a project to Slack, Jira, GitHub Issues, a webhook, a SIEM
or the events of GitHub. The requests are in `docs/API.md`. The program stores no secret: it names
an environment variable, and the person who runs the server sets it for the sender.

`watch --project <ID>` asks the API while it waits. After a push to the main branch of the
connected repository it scans at once. It needs `CSX_API_URL` and `CSX_API_TOKEN`.

## The website

The website shows everything of one project: overview, accounts, resources, map, findings, guard
rules, guardian, fixes, architect, money, chat, history, reports, jobs, connections and settings.
It only shows what the API gives to you, and it changes nothing in AWS.

Look at it with example data, without an API (Node.js 22 or newer):

```powershell
cd web
npm ci
npm run dev
# open http://localhost:3000/dashboard
```

With your own data, start the API and follow "Website with your own data" in `docs/API.md`.

- Press `/` to search resources, findings, rules, fixes and pages.
- "Messages" shows news of your projects. Read and unread is kept for each person.
- "Dashboard", "Choose tiles": choose, order and remove tiles, saved for you in this project.
- "Reports": read, print or save a month as CSV. A plan (weekly or monthly, with a time zone) is
  made by the worker once for each period, also after a break.
- Notes on a finding, resource or fix are seen by the whole project. Only the writer changes them,
  and earlier versions stay.
- "Fixes", one fix: the exact change, the check, what else is touched, all decisions and the proof.
  A value is shown only for an attribute that a rule judges.
- A guard rule written in words shows, before you save it, what it would find in your newest scan.
  If the scan did not read all that the rule needs, it says "not checked".

Pages for people and rules: "Organisations" (teams, roles, leaving), "Invitations" (make, use,
take back), "Approval rules" (each environment, automatic approval, the emergency path) and "AI
settings". "Jobs" sends a check and registers a fix from a Pass.

## Watching the product itself

For people who run the API. The requests and the settings are in `docs/API.md`.

- The website page "Status" shows if the parts work, how old the data is and which alerts are open.
- The program opens an incident when it notices misuse or a broken safety rule, for example many
  wrong tokens, a broken audit chain or an approval faster than a person can read.
- An owner moves an incident from open to contained, solved and looked back at. Closing needs a
  result. In an incident an owner can end a person's tokens, pause a connection, switch AI off and
  stop approvals. Each step asks again and is in the audit. Nothing touches AWS.
- An owner sets how long each kind of data is kept, can try it first, and then remove.
- An owner of an organisation can take out all its data as one file, and delete it.
- What to do for each alert is in `docs/guides/`.

## Load, failures and recovery

For people who run the API. The commands run in the folder of the repository.

- The API keeps a few connections to the database open (`CSX_DB_POOL_SIZE`, without it 10). With
  too much at once it answers 503 or 429 with `Retry-After`, and works again when the load is gone.
- When the database is away, `/readyz` says no. All programs go on by themselves when it is back.
- A worker that is ended in the middle of a job does not use up a try of the job. Another worker
  takes it after a minute.
- To see it under load, with a local database only:

```powershell
python tools/load.py --api http://127.0.0.1:8000 --database <address of the database owner> --seconds 60
```

Recovery to a chosen minute works for a PostgreSQL whose data folder you can reach. It does not
work for the containers of Compose; for those, `python tools/backup.py save <file>` keeps the state of
one moment. The steps for the log are at the top of `tools/backup.py`. To try the whole way on your
computer, without touching your data:

```powershell
python -m pip install pixeltable-pgserver==0.7.2
python tools/drill.py
```

It ends with `"ok": true` and the seconds that the recovery took.

## Run it on servers

The files for Kubernetes are in `deploy/kubernetes`, with a stage `test` and a stage `production`.
The Terraform code for AWS is in `deploy/terraform`. Nothing of it was applied to a real cloud.

```powershell
cloudspartanx stages diff test production     # what differs between the stages
python -m cloudspartanx_api.admin check-config --program api   # is something missing or dangerous?
```

For the person who runs it there is one command each to save, restore, change a database password
or a signing key, end all sessions and stop all outgoing messages. Each takes `--trial`. What to do
when something goes wrong is in the [runbook](RUNBOOK.md).

## Use it from an AI tool (MCP)

```powershell
pip install -e ".[mcp]"
cloudspartanx mcp --root C:\path\to\terraform
```

The server has four read-only tools: check two folders, explain a finding, show the impact, estimate the cost. It reads only below the folders you name, and it has no network port.

## All clouds in one place

One `connections.toml` can hold accounts of AWS, Azure and Google Cloud. Only the AWS part takes a
role; the other two name a subscription or a project.

```toml
[[connections]]
name = "shop-aws"
role_arn = "arn:aws:iam::<account>:role/csx"
external_id_env = "CSX_EXTERNAL_ID"
regions = ["us-east-1"]

[[connections]]
name = "shop-azure"
cloud = "azure"
subscription = "<subscription id>"

[[connections]]
name = "shop-google"
cloud = "gcp"
project = "<project id>"
```

```
cloudspartanx scan --aws --connections connections.toml --out myscan
cloudspartanx watch --aws --connections connections.toml --rules rules.json --data WATCH --once
cloudspartanx guardian --checks
```

`--aws` reads the real accounts of the file, also those of Azure and Google Cloud. `--fake` in its
place tries it without any account.

* One scan gives one set. A cloud that cannot be read does not stop the others.
* The same problem has the same words and the same risk score in every cloud.
* A guard rule about open ports, public storage, running hours, tags or labels, and regions counts
  for all clouds. It says for which clouds it counts. What it cannot judge is **Not checked**.
* `guardian --checks` shows which check exists for which cloud. **Missing is not clean.**
* Money has one total with the part of each cloud. "at least" means that something was not read or
  has no known price.
* The website has a filter and a small label for the cloud.
* `watch` sends public storage or a database that becomes public in any cloud in the same round.

Repairs for Azure and Google Cloud: closing a port that is open to the internet, and closing public
storage. Each is a change of your code that passes `check`. The findings file is the same as for
AWS. Everything else gets a plan for a person.

```
cloudspartanx fix-findings --findings findings.json --code infra --allowed-range 10.0.0.0/8 --dry-run --out change
```

To see where an Azure or Google resource is written in your code, give the state file. Only the
address, type and ID of each resource are read.

```
cloudspartanx impact --snapshot azure.json --resource <key> --state terraform.tfstate --code infra
```

## Read Google Cloud

Set it up with [GCP_SETUP.md](GCP_SETUP.md). It only reads. It has not been tried against real
Google Cloud.

```
cloudspartanx gcp connect template
cloudspartanx gcp connect check --project <id>
cloudspartanx scan --gcp --project <id> --snapshot-out gcp.json
cloudspartanx findings --data DATA --snapshot gcp.json
cloudspartanx impact --snapshot gcp.json --resource <key>
cloudspartanx money today --snapshot gcp.json
cloudspartanx watch --gcp --gcp-project <id> --data WATCH --once
cloudspartanx upload --snapshot gcp.json
```

* A scan names what is a problem and what is **Not checked**. A service that is switched off is
  `off`, and that is not clean.
* `check` on code of `google` only: newly opening SSH, RDP or a database port to the internet is
  Block. Pass is possible for `labels`, the `description` of a firewall rule, fewer
  `source_ranges` of a rule that only lets in, and making public access prevention of a bucket
  `enforced`. Everything else is Not checked.

## Read Azure

Set it up with [AZURE_SETUP.md](AZURE_SETUP.md). It only reads. It has not been tried against real
Azure.

```
cloudspartanx azure connect template
cloudspartanx azure connect check --subscription <id>
cloudspartanx scan --azure --subscription <id> --snapshot-out azure.json
cloudspartanx findings --data DATA --snapshot azure.json
cloudspartanx impact --snapshot azure.json --resource <key>
cloudspartanx money today --snapshot azure.json
cloudspartanx watch --azure --subscription <id> --data WATCH --once
cloudspartanx upload --snapshot azure.json
```

* A scan names what is a problem and what is **Not checked**. Not checked is not clean.
* A finding is solved only by a later scan that read and judged everything it needs.
* `check` on code of `azurerm` only: newly opening SSH, RDP or a database port to the internet is
  Block. Pass is possible for `tags`, the `description` of a security rule, requiring HTTPS on a
  storage account, switching off public network access of a storage account or database
  server, fewer senders of a rule that lets in, and forbidding public reading of blobs.
  Everything else is Not checked.

## Test a model with one command

These commands use a model that runs on your computer with [Ollama](https://ollama.com). They
download nothing and switch nothing on. Run them in the folder of the repository.

    cloudspartanx eval all --model ollama:<name>

It asks all question sets in a fixed order: chat, explanations, guard rules, search with vectors,
fixes, fixes after a failed try. It says first how many questions there are, checks the model, its
digest and the free memory, times the first three questions and says how long the rest will take.
Each answer is saved at once. You can stop it (Ctrl+C) and run the same command again; a question
that has an answer is not asked again. The fix sets need `terraform`; without it they are "not
run". The result is `evals/results/all-<name>.json`, and the report beside it ends in `.md`.

    cloudspartanx eval report RESULT.json       # the report again
    cloudspartanx eval marks RESULT.json        # the pass marks of evals/PASS_MARKS.md
    cloudspartanx eval sheet RESULT.json --out sheet.md     # 30 explanations to read
    cloudspartanx eval count sheet.md           # count your yes, no and remarks
    cloudspartanx eval training                 # is a test question in the training data?
    cloudspartanx eval all --model ollama:<name> --open-hidden

The last command also asks the hidden questions. A model gets them once; the program writes this
down in `evals/results/hidden_opened.jsonl`. Keep that file and commit it.

To try the training script without a GPU and to compare two results:

    python tools/dataset/train_qlora.py trial --out trial1
    python tools/dataset/train_qlora.py compare --current current.json --new new.json

## Key safety rules

- An unknown value is never a Pass.
- Stale, partial, or failed scans never mark findings fixed, never remove resources, and never report clean/small impact.
- History is append-only.
