"""Step 3 tests: AWS scan, state map, and matching (4 cases)."""

from __future__ import annotations

import json
import logging
from pathlib import Path

from moto import mock_aws

from cloudspartanx.fake_aws import simulated_deploy
from cloudspartanx.scan import format_scan_plain, match_findings, scan_aws
from cloudspartanx.state_map import load_state_map

REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO_TF = REPO_ROOT / "demo" / "terraform"


def _find_line(path: Path, needle: str) -> int:
    for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if needle in line:
            return idx
    raise AssertionError(f"{needle!r} not found in {path}")


def test_demo_scan_finds_one_high_ssh_finding_at_exact_line(tmp_path: Path) -> None:
    with mock_aws():
        deployed = simulated_deploy(DEMO_TF, state_dir=tmp_path)
        scan = scan_aws(deployed.session)
        smap = load_state_map(deployed.state_path)
        matched, _warnings = match_findings(
            scan, smap, DEMO_TF, inline_rule_groups=deployed.inline_rule_groups
        )

    assert len(matched) == 1
    m = matched[0]
    assert m.finding.finding_type == "SSH_OPEN_TO_INTERNET"
    assert m.finding.severity == "High"
    assert m.finding.can_reach_db is True
    assert m.status == "matched"
    assert m.address == "aws_security_group_rule.app_ssh_public"
    assert m.file == "main.tf"
    assert m.line == _find_line(
        DEMO_TF / "main.tf", 'resource "aws_security_group_rule" "app_ssh_public"'
    )


def test_unmanaged_ssh_rule_is_not_managed_by_terraform(tmp_path: Path) -> None:
    with mock_aws():
        deployed = simulated_deploy(DEMO_TF, state_dir=tmp_path)
        ec2 = deployed.session.client("ec2", region_name=deployed.region)
        rogue_sg = ec2.create_security_group(GroupName="rogue", Description="unmanaged")["GroupId"]
        ec2.authorize_security_group_ingress(
            GroupId=rogue_sg,
            IpPermissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                }
            ],
        )
        scan = scan_aws(deployed.session)
        smap = load_state_map(deployed.state_path)
        matched, _ = match_findings(
            scan, smap, DEMO_TF, inline_rule_groups=deployed.inline_rule_groups
        )

    unmanaged = [m for m in matched if m.finding.group_id == rogue_sg]
    assert len(unmanaged) == 1
    assert unmanaged[0].status == "unmanaged"
    assert "Not managed by Terraform" in unmanaged[0].message
    assert unmanaged[0].auto_fix_allowed is False


def test_duplicate_id_in_state_is_not_checked(tmp_path: Path) -> None:
    with mock_aws():
        deployed = simulated_deploy(DEMO_TF, state_dir=tmp_path)
        state_doc = json.loads(deployed.state_path.read_text(encoding="utf-8"))
        rule_entry = next(r for r in state_doc["resources"] if r["name"] == "app_ssh_public")
        duplicate = json.loads(json.dumps(rule_entry))
        duplicate["name"] = "app_ssh_public_copy"
        state_doc["resources"].append(duplicate)
        dup_state = tmp_path / "dup.tfstate"
        dup_state.write_text(json.dumps(state_doc), encoding="utf-8")

        scan = scan_aws(deployed.session)
        smap = load_state_map(dup_state)
        matched, _ = match_findings(
            scan, smap, DEMO_TF, inline_rule_groups=deployed.inline_rule_groups
        )

    assert len(matched) == 1
    assert matched[0].status == "not_checked"
    assert "Not checked" in matched[0].message
    assert matched[0].auto_fix_allowed is False


def test_secret_in_state_file_never_leaks(tmp_path: Path, caplog) -> None:
    secret = "SUPER_SECRET_DB_PASSWORD_XYZ_98765"
    with mock_aws():
        deployed = simulated_deploy(DEMO_TF, state_dir=tmp_path)
        state_doc = json.loads(deployed.state_path.read_text(encoding="utf-8"))
        for r in state_doc["resources"]:
            if r["type"] == "aws_db_instance":
                r["instances"][0]["attributes"]["password"] = secret
        secret_state = tmp_path / "secret.tfstate"
        secret_state.write_text(json.dumps(state_doc), encoding="utf-8")

        with caplog.at_level(logging.DEBUG):
            scan = scan_aws(deployed.session)
            smap = load_state_map(secret_state)
            matched, warnings = match_findings(
                scan, smap, DEMO_TF, inline_rule_groups=deployed.inline_rule_groups
            )
            plain = format_scan_plain(matched, warnings)
            as_json = json.dumps([m.to_dict() for m in matched])

    assert secret not in repr(smap)
    assert secret not in plain
    assert secret not in as_json
    assert secret not in caplog.text
