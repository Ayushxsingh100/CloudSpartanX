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

## Key safety rules

- An unknown value is never a Pass.
- Stale, partial, or failed scans never mark findings fixed, never remove resources, and never report clean/small impact.
- History is append-only.
