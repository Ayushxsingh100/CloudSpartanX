"""Programmatic verifier for Phase 9 guard policies (Phase 9D)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from cloudspartanx.guard_eval import describe_policy_plain, evaluate_guard_policy
from cloudspartanx.guard_policy import policy_hash
from cloudspartanx.guard_templates import build_from_template


@dataclass(frozen=True)
class VerificationResult:
    passed: bool
    policy_hash: str
    plain_english: str
    failures: tuple[str, ...]
    examples: tuple[dict[str, Any], ...]
    tested_status: str  # "verified" | "not_fully_tested"


def _perm(proto: str, low: int | None, high: int | None, **sources: Any) -> dict[str, Any]:
    return {
        "IpProtocol": proto,
        "FromPort": low,
        "ToPort": high,
        "IpRanges": [{"CidrIp": c} for c in sources.get("v4", ())],
        "Ipv6Ranges": [{"CidrIpv6": c} for c in sources.get("v6", ())],
        "UserIdGroupPairs": [],
        "PrefixListIds": [{"PrefixListId": p} for p in sources.get("lists", ())],
    }


def _cases_for_spec(spec: dict[str, Any], now: datetime) -> list[tuple[str, dict[str, Any], str]]:
    """Return list of (label, resource, expected_status: breach|clean|not_checked)."""
    tid = spec.get("template")
    if tid == "gpu_max_hours":
        h = float(spec["hours"])

        def _srv(kind: str, age: float, state: str = "running") -> dict[str, Any]:
            launched = (now - timedelta(hours=age)).isoformat()
            return {"InstanceType": kind, "LaunchTime": launched, "State": state}

        over, under = h + 0.01, max(h - 0.01, h / 2)
        return [
            ("gpu_over_limit", _srv("g5.xlarge", over), "breach"),
            ("gpu_exact_edge", _srv("g5.xlarge", h), "clean"),
            ("gpu_under_limit", _srv("g5.xlarge", under), "clean"),
            *(
                (f"gpu_{kind}", _srv(kind, over), "breach")
                for kind in ("g4dn.xlarge", "gr6.4xlarge", "p4d.24xlarge", "p5.48xlarge")
            ),
            *(
                (f"ai_chip_{kind}", _srv(kind, over), "breach")
                for kind in ("trn1.2xlarge", "inf2.xlarge")
            ),
            *(
                (f"non_gpu_{kind}", _srv(kind, h + 1000), "clean")
                for kind in ("t3.micro", "m6i.large", "c7g.large", "r6g.large", "i4i.large")
            ),
            ("gpu_stopped", _srv("g5.xlarge", over, "stopped"), "clean"),
            (
                "missing_launch_time",
                {"InstanceType": "g5.xlarge", "State": "running"},
                "not_checked",
            ),
            ("missing_type", {"LaunchTime": now.isoformat(), "State": "running"}, "not_checked"),
            ("missing_state", {**_srv("g5.xlarge", over), "State": None}, "not_checked"),
        ]
    if tid == "max_instance_type":
        allowed = [str(t) for t in spec["allowed_types"]]
        others = [
            t for t in ("t3.nano", "m6i.large", "p5.48xlarge", "x9.other") if t not in allowed
        ]
        return [
            *((f"allowed_{t}", {"InstanceType": t}, "clean") for t in allowed),
            *((f"other_{t}", {"InstanceType": t}, "breach") for t in others),
            ("part_of_a_name", {"InstanceType": allowed[0][:-1]}, "breach"),
            ("missing_type", {"InstanceId": "i-miss"}, "not_checked"),
        ]
    if tid == "no_open_port":
        port = int(spec["port"])
        below, above = (0, port - 1) if port else (1, 1), (port + 1, 65535)
        above = above if port < 65535 else (port - 1, port - 1)
        cases: list[tuple[str, list[dict[str, Any]], str]] = [
            ("open_ipv4", [_perm("tcp", port, port, v4=["0.0.0.0/0"])], "breach"),
            ("open_ipv6", [_perm("tcp", port, port, v6=["::/0"])], "breach"),
            ("open_all_traffic", [_perm("-1", None, None, v4=["0.0.0.0/0"])], "breach"),
            ("open_port_range", [_perm("tcp", 0, 65535, v4=["0.0.0.0/0"])], "breach"),
            (
                "open_in_two_halves",
                [
                    _perm("tcp", port, port, v4=["0.0.0.0/1"]),
                    _perm("tcp", port, port, v4=["128.0.0.0/1"]),
                ],
                "breach",
            ),
            ("ports_below", [_perm("tcp", *below, v4=["0.0.0.0/0"])], "clean"),
            ("ports_above", [_perm("tcp", *above, v4=["0.0.0.0/0"])], "clean"),
            ("private_source", [_perm("tcp", port, port, v4=["10.0.0.0/8"])], "clean"),
            ("one_address", [_perm("tcp", port, port, v4=["203.0.113.7/32"])], "clean"),
            ("no_rules", [], "clean"),
            ("prefix_list", [_perm("tcp", port, port, lists=["pl-1"])], "not_checked"),
        ]
        return [
            *((label, {"IpPermissions": perms}, want) for label, perms, want in cases),
            ("missing_rules", {"GroupId": "sg-miss"}, "not_checked"),
        ]
    if tid in ("rds_encrypted", "no_public_rds", "rds_min_backup_days", "unattached_volume"):
        field_name, bad, good = {
            "rds_encrypted": ("StorageEncrypted", [False], [True]),
            "no_public_rds": ("PubliclyAccessible", [True], [False]),
            "unattached_volume": ("State", ["available"], ["in-use"]),
            "rds_min_backup_days": (
                "BackupRetentionPeriod",
                sorted({0, int(spec.get("min_days", 1)) - 1}),
                [int(spec.get("min_days", 1)), int(spec.get("min_days", 1)) + 1],
            ),
        }[str(tid)]
        return [
            *((f"bad_{v}", {field_name: v}, "breach") for v in bad),
            *((f"good_{v}", {field_name: v}, "clean") for v in good),
            ("missing_field", {"Other": 1}, "not_checked"),
        ]
    if tid == "name_matches_pattern":
        pattern = str(spec["pattern"])
        plain = re.sub(r"[^A-Za-z0-9_-]", "", pattern)
        names = {"", "x", "zz-other-9", plain, f"{plain}1", f"{plain}-web-1", f"x-{plain}"}
        return [
            *(
                (
                    f"name_{n or 'empty'}",
                    {"Name": n},
                    "clean" if re.search(pattern, n) else "breach",
                )
                for n in sorted(names)
            ),
            ("missing_name", {"InstanceId": "i-miss"}, "not_checked"),
        ]
    return []


def verify_policy(
    policy: dict[str, Any],
    spec: dict[str, Any] | None,
    *,
    now: datetime | None = None,
) -> VerificationResult:
    """Verify a policy against program-generated test cases from its typed spec."""
    now_utc = (now or datetime(2026, 12, 28, 12, 0, 0, tzinfo=UTC)).astimezone(UTC)
    digest = policy_hash(policy)
    plain = describe_policy_plain(policy)
    if not spec:
        return VerificationResult(
            passed=False,
            policy_hash=digest,
            plain_english=plain,
            failures=("missing typed spec: policy cannot be fully verified",),
            examples=(),
            tested_status="not_fully_tested",
        )
    cases = _cases_for_spec(spec, now_utc)
    if not cases:
        return VerificationResult(
            passed=False,
            policy_hash=digest,
            plain_english=plain,
            failures=("no generated test cases for spec",),
            examples=(),
            tested_status="not_fully_tested",
        )
    failures: list[str] = []
    wanted = build_from_template(str(spec["template"]), spec).policy
    if wanted is None or policy.get("resource") != wanted["resource"]:
        failures.append(f"the rule checks {policy.get('resource')}, not what was asked for")
    examples: list[dict[str, Any]] = []
    for label, resource, expected in cases:
        out = evaluate_guard_policy(policy, [resource], now=now_utc)
        actual = out["status"]
        if len(examples) < 3:
            examples.append({"case": label, "expected": expected, "actual": actual})
        if actual != expected:
            failures.append(f"{label}: expected {expected}, got {actual}")
    passed = not failures
    return VerificationResult(
        passed=passed,
        policy_hash=digest,
        plain_english=plain,
        failures=tuple(failures),
        examples=tuple(examples),
        tested_status="verified" if passed else "not_fully_tested",
    )


def can_enable_rule(state: str, current_hash: str, verified_hash: str | None) -> bool:
    """Only a verified rule whose hash still matches can be switched ON."""
    return state == "verified" and bool(verified_hash) and current_hash == verified_hash
