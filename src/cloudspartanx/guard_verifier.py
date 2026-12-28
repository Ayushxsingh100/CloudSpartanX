"""Programmatic verifier for Phase 9 guard policies (Phase 9D)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from cloudspartanx.guard_eval import describe_policy_plain, evaluate_guard_policy
from cloudspartanx.guard_policy import policy_hash


@dataclass(frozen=True)
class VerificationResult:
    passed: bool
    policy_hash: str
    plain_english: str
    failures: tuple[str, ...]
    examples: tuple[dict[str, Any], ...]
    tested_status: str  # "verified" | "not_fully_tested"


def _cases_for_spec(spec: dict[str, Any], now: datetime) -> list[tuple[str, dict[str, Any], str]]:
    """Return list of (label, resource, expected_status: breach|clean|not_checked)."""
    tid = spec.get("template")
    if tid == "gpu_max_hours":
        h = float(spec["hours"])
        return [
            (
                "gpu_over_limit",
                {
                    "InstanceId": "i-over",
                    "InstanceType": "g5.xlarge",
                    "LaunchTime": (now - timedelta(hours=h + 0.5)).isoformat(),
                },
                "breach",
            ),
            (
                "gpu_exact_edge",
                {
                    "InstanceId": "i-edge",
                    "InstanceType": "g5.xlarge",
                    "LaunchTime": (now - timedelta(hours=h)).isoformat(),
                },
                "clean",
            ),
            (
                "gpu_under_limit",
                {
                    "InstanceId": "i-under",
                    "InstanceType": "g5.xlarge",
                    "LaunchTime": (now - timedelta(hours=max(0.1, h - 0.5))).isoformat(),
                },
                "clean",
            ),
            (
                "non_gpu_old",
                {
                    "InstanceId": "i-cpu",
                    "InstanceType": "t3.micro",
                    "LaunchTime": (now - timedelta(hours=h + 5)).isoformat(),
                },
                "clean",
            ),
            (
                "missing_launch_time",
                {"InstanceId": "i-miss", "InstanceType": "g5.xlarge"},
                "not_checked",
            ),
        ]
    if tid == "rds_encrypted":
        return [
            (
                "unencrypted",
                {"DBInstanceIdentifier": "db-bad", "StorageEncrypted": False},
                "breach",
            ),
            ("encrypted", {"DBInstanceIdentifier": "db-ok", "StorageEncrypted": True}, "clean"),
            ("missing_field", {"DBInstanceIdentifier": "db-miss"}, "not_checked"),
        ]
    if tid == "no_public_rds":
        return [
            ("public", {"DBInstanceIdentifier": "db-bad", "PubliclyAccessible": True}, "breach"),
            ("private", {"DBInstanceIdentifier": "db-ok", "PubliclyAccessible": False}, "clean"),
            ("missing_field", {"DBInstanceIdentifier": "db-miss"}, "not_checked"),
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
