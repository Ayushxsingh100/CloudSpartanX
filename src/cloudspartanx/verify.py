"""Second-scan verification: mark a fix trusted only after AWS proves it is gone."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import boto3

from cloudspartanx.scan import check_group_ssh_rules_private, scan_aws
from cloudspartanx.state_map import load_state_map


@dataclass(frozen=True)
class VerifyResult:
    trusted: bool
    target_sg_address: str
    group_id: str
    reasons: list[str] = field(default_factory=list)

    def format_plain(self) -> str:
        status = "TRUSTED" if self.trusted else "NOT TRUSTED"
        lines = [f"Second scan result: {status} ({self.target_sg_address})"]
        if self.group_id:
            lines.append(f"  Group ID: {self.group_id}")
        for r in self.reasons:
            lines.append(f"  - {r}")
        return "\n".join(lines)


def verify_fix(
    session: boto3.Session,
    state_path: Path,
    target_sg_address: str,
    *,
    allow_real_aws: bool = False,
) -> VerifyResult:
    """Re-scan AWS and verify the original problem is gone and SSH extra guard passes."""
    try:
        state_map = load_state_map(state_path)
    except Exception as exc:
        return VerifyResult(
            trusted=False,
            target_sg_address=target_sg_address,
            group_id="",
            reasons=[f"cannot read state file: {exc}"],
        )

    entry = state_map.by_address.get(target_sg_address)
    if entry is None:
        return VerifyResult(
            trusted=False,
            target_sg_address=target_sg_address,
            group_id="",
            reasons=[f"security group {target_sg_address} not found in current state file"],
        )
    group_id = entry.aws_id

    if group_id in state_map.duplicate_ids:
        return VerifyResult(
            trusted=False,
            target_sg_address=target_sg_address,
            group_id=group_id,
            reasons=[f"two addresses claim {group_id} in current state file"],
        )

    try:
        scan = scan_aws(session, allow_real_aws=allow_real_aws)
    except Exception as exc:
        return VerifyResult(
            trusted=False,
            target_sg_address=target_sg_address,
            group_id=group_id,
            reasons=[f"second scan failed: {exc}"],
        )

    ec2_unreadable = [
        item
        for item in scan.not_checked
        if item.startswith(("ec2:describe_security_groups", "ec2:describe_security_group_rules"))
    ]
    if ec2_unreadable:
        return VerifyResult(
            trusted=False,
            target_sg_address=target_sg_address,
            group_id=group_id,
            reasons=["could not read security group state from AWS: " + "; ".join(ec2_unreadable)],
        )

    # C2: the security group ID from state must actually exist in the scanned AWS inventory
    if not any(sg.get("GroupId") == group_id for sg in scan.inventory.security_groups):
        return VerifyResult(
            trusted=False,
            target_sg_address=target_sg_address,
            group_id=group_id,
            reasons=["the security group was not found in AWS"],
        )

    remaining = [
        f
        for f in scan.findings
        if f.group_id == group_id and f.finding_type == "SSH_OPEN_TO_INTERNET"
    ]
    if remaining:
        descs = "; ".join(f.description for f in remaining)
        return VerifyResult(
            trusted=False,
            target_sg_address=target_sg_address,
            group_id=group_id,
            reasons=[f"original problem is still present: {descs}"],
        )

    guard_ok, violations = check_group_ssh_rules_private(scan.inventory, group_id)
    if not guard_ok:
        return VerifyResult(
            trusted=False,
            target_sg_address=target_sg_address,
            group_id=group_id,
            reasons=["SSH extra guard failed on AWS: " + "; ".join(violations)],
        )

    return VerifyResult(
        trusted=True,
        target_sg_address=target_sg_address,
        group_id=group_id,
        reasons=[
            "second scan completed",
            "original SSH_OPEN_TO_INTERNET finding is gone",
            "security group passes the SSH private-range extra guard in AWS",
        ],
    )
