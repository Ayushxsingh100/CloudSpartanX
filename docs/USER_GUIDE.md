# CloudSpartanX User Guide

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
5. `cloudspartanx scan --connections connections.toml --out myscan` scans all of them.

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

Always read the line "It checks this". It is made from the rule itself. If your sentence is not clear, you get a question and no rule. A scan cannot check tags other than the name, other regions, prices, or how much something is used.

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

## Use it from an AI tool (MCP)

```powershell
pip install -e ".[mcp]"
cloudspartanx mcp --root C:\path\to\terraform
```

The server has four read-only tools: check two folders, explain a finding, show the impact, estimate the cost. It reads only below the folders you name, and it has no network port.

## Key safety rules

- An unknown value is never a Pass.
- Stale, partial, or failed scans never mark findings fixed, never remove resources, and never report clean/small impact.
- History is append-only.
