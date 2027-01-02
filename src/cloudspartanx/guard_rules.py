"""Prepare, prove and run saved guard rules. Used by the command line, the scan and the API."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Final

from cloudspartanx.guard_clouds import clouds_of
from cloudspartanx.guard_inputs import READS_FOR_RESOURCE, check_policy_on_snapshot
from cloudspartanx.guard_templates import TEMPLATE_PARAMS, build_from_template
from cloudspartanx.guard_verifier import verify_policy

RULES_SCHEMA: Final = "cloudspartanx-guard-rules-1"
MAX_RULES: Final = 50
MAX_NAMED: Final = 50
SEVERITIES: Final = ("Critical", "High", "Medium", "Low")
RULE_PREFIX: Final = "GUARD_RULE:"
_RULE_KEYS: Final = {"words", "template", "params", "severity", "policy_hash"}


def prepare_rule(template: str, params: dict[str, Any]) -> dict[str, Any]:
    """Build a rule from a template and prove it on made-up cases. Raises ValueError if it fails."""
    if template not in TEMPLATE_PARAMS or not isinstance(params, dict):
        raise ValueError("unknown kind of rule")
    if set(params) - {"only_ids", "non_production", "clouds"} != set(TEMPLATE_PARAMS[template]):
        needed = ", ".join(TEMPLATE_PARAMS[template]) or "no values"
        raise ValueError(f"this kind of rule needs: {needed}")
    if "only_ids" in params and not (
        isinstance(params["only_ids"], list) and 1 <= len(params["only_ids"]) <= MAX_NAMED
    ):
        raise ValueError(f"a rule can name 1 to {MAX_NAMED} resources")
    try:
        policy = build_from_template(template, params).policy
        assert policy is not None
        proof = verify_policy(policy, {"template": template, **params})
    except (TypeError, KeyError, OverflowError) as exc:
        raise ValueError("a value of this rule has the wrong form") from exc
    if not proof.passed:
        raise ValueError(
            "this rule did not give the expected answers: " + "; ".join(proof.failures)
        )
    return {
        "template": template,
        "params": params,
        "policy": policy,
        "policy_hash": proof.policy_hash,
        "plain": proof.plain_english,
        "examples": list(proof.examples),
        "clouds": clouds_of(policy),
    }


def load_rules_file(path: Path) -> list[dict[str, Any]]:
    """Read a rules file. Every rule is built and proven again, and its hash must still fit."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or set(data) != {"schema", "rules"}:
        raise ValueError("not a guard rules file")
    if data["schema"] != RULES_SCHEMA or not isinstance(data["rules"], list):
        raise ValueError("not a guard rules file")
    if len(data["rules"]) > MAX_RULES:
        raise ValueError(f"a rules file can hold {MAX_RULES} rules")
    out: list[dict[str, Any]] = []
    for item in data["rules"]:
        if not isinstance(item, dict) or set(item) != _RULE_KEYS:
            raise ValueError("a guard rule has missing or unknown fields")
        if item["severity"] not in SEVERITIES:
            raise ValueError("a guard rule has an unknown severity")
        rule = prepare_rule(item["template"], item["params"])
        if rule["policy_hash"] != item["policy_hash"]:
            raise ValueError("a guard rule was changed after it was proven. Make it again.")
        out.append({**rule, "words": str(item["words"]), "severity": item["severity"]})
    return out


def add_to_rules_file(path: Path, words: str, rule: dict[str, Any], severity: str) -> int:
    """Add one proven rule to a rules file. Returns how many rules it holds now."""
    target = Path(path)
    rules = load_rules_file(target) if target.exists() else []
    kept = [r for r in rules if r["policy_hash"] != rule["policy_hash"]]
    if len(kept) >= MAX_RULES:
        raise ValueError(f"a rules file can hold {MAX_RULES} rules")
    kept.append({**rule, "words": words, "severity": severity})
    doc = {"schema": RULES_SCHEMA, "rules": [{k: r[k] for k in sorted(_RULE_KEYS)} for r in kept]}
    target.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return len(kept)


def run_rule(
    policy: dict[str, Any], snapshot: dict[str, Any], *, now: datetime
) -> tuple[dict[str, Any], list[dict[str, Any]], list[str]]:
    """Run one rule. Returns (short result, breaking resources, keys that were not judged)."""
    result = check_policy_on_snapshot(policy, snapshot, now=now)
    unjudged = [str(m["resource"].get("ResourceKey") or "") for m in result["not_checked"]]
    short = {
        "status": result["status"],
        "breaches": len(result["breaches"]),
        "not_checked": len(unjudged),
        "snapshot_state": result["snapshot_state"],
        "captured_at": result["captured_at"],
    }
    return short, result["breaches"], unjudged


def reads_of(policy: dict[str, Any]) -> list[str]:
    """The reads that a rule depends on. Its findings are fixed only after these are complete."""
    extra = {"public_access_blocked": "s3:public_access", "default_encryption": "s3:encryption"}
    names = {str(next(iter(flt), "")) for flt in policy["filters"]}
    return [*READS_FOR_RESOURCE[policy["resource"]], *(extra[n] for n in extra if n in names)]
