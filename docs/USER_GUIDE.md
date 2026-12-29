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

## Key safety rules

- An unknown value is never a Pass.
- Stale, partial, or failed scans never mark findings fixed, never remove resources, and never report clean/small impact.
- History is append-only.
