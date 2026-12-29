"""Isolated Cloud Custodian runner process (Phase 9A).

Reads JSON on stdin: {"policy": {...}, "resources": [...], "now": "<iso>"}.
Writes JSON on stdout: {"status": "ok"|"not_checked", "hits": [...], "error": "..."}.

AWS API calls are unconditionally disabled before any policy is loaded.
"""

from __future__ import annotations

import json
import sys
from typing import Any

MAX_POLICY_BYTES = 1_000_000
MAX_RESOURCES = 5_000


def _forbid_aws_call(_self: Any, operation_name: str, _api_params: Any) -> None:
    raise RuntimeError(f"AWS calls are forbidden in guard runner: {operation_name}")


def run_policy(payload: dict[str, Any]) -> dict[str, Any]:
    policy = payload.get("policy")
    resources = payload.get("resources")
    if not isinstance(policy, dict):
        return {"status": "not_checked", "hits": [], "error": "invalid policy object"}
    if not isinstance(resources, list):
        return {"status": "not_checked", "hits": [], "error": "invalid resources list"}
    if len(resources) > MAX_RESOURCES:
        return {"status": "not_checked", "hits": [], "error": "too many resources"}

    raw_policy = json.dumps(policy)
    if len(raw_policy.encode("utf-8")) > MAX_POLICY_BYTES:
        return {"status": "not_checked", "hits": [], "error": "policy exceeds 1 MB limit"}

    # Disable every AWS API call BEFORE importing/building policies.
    try:
        import botocore.client

        botocore.client.BaseClient._make_api_call = _forbid_aws_call  # noqa: SLF001
    except Exception as exc:
        return {"status": "not_checked", "hits": [], "error": f"cannot disable AWS calls: {exc}"}

    try:
        from c7n.config import Config
        from c7n.policy import PolicyCollection
        from c7n.resources import load_resources
        from c7n.schema import validate

        res_type = str(policy.get("resource") or "")
        load_resources((res_type,))
        data = {"policies": [policy]}
        errors = validate(data)
        if errors:
            return {"status": "not_checked", "hits": [], "error": f"schema invalid: {errors[0]}"}
        config = Config.empty(region="us-east-1", account_id="000000000000")
        loaded = list(PolicyCollection.from_data(data, config))[0]
        # Custodian crashes without these fields. They never decide a result here.
        for res in resources:
            res.setdefault("OwnerId", "000000000000")
            res.setdefault("BlockDeviceMappings", [])
        hits = loaded.resource_manager.filter_resources(resources)
        return {"status": "ok", "hits": hits, "error": ""}
    except Exception as exc:
        return {"status": "not_checked", "hits": [], "error": f"{type(exc).__name__}: {exc}"}


def main() -> int:
    try:
        raw = sys.stdin.read(MAX_POLICY_BYTES * 4)
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            result = {"status": "not_checked", "hits": [], "error": "expected JSON object"}
        else:
            result = run_policy(payload)
    except Exception as exc:
        result = {"status": "not_checked", "hits": [], "error": f"{type(exc).__name__}: {exc}"}
    sys.stdout.write(json.dumps(result) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
