"""Review fixes tests for Part C: AWS guard, verify, inline matching (3 cases)."""

from __future__ import annotations

import shutil
from pathlib import Path

import boto3
import pytest
from moto import mock_aws

from cloudspartanx.fake_aws import FakeAwsError, simulated_deploy
from cloudspartanx.scan import RealAwsRefusedError, match_findings, scan_aws
from cloudspartanx.state_map import load_state_map
from cloudspartanx.verify import verify_fix

REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO_TF = REPO_ROOT / "demo" / "terraform"


def test_scan_and_simulated_deploy_refuse_outside_mock_aws(tmp_path: Path) -> None:
    session = boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        region_name="us-east-1",
    )
    with pytest.raises(RealAwsRefusedError):
        scan_aws(session)
    with pytest.raises(FakeAwsError):
        simulated_deploy(DEMO_TF, session=session, state_dir=tmp_path)


def test_second_scan_with_stale_state_file_is_not_trusted(tmp_path: Path) -> None:
    # First deploy writes a state file with old SG IDs
    with mock_aws():
        old_deploy = simulated_deploy(DEMO_TF, state_dir=tmp_path / "old_state")
        stale_state = old_deploy.state_path

    # Second deploy is a fresh account where the old SG ID does not exist
    with mock_aws():
        new_deploy = simulated_deploy(DEMO_TF, state_dir=tmp_path / "new_state")
        result = verify_fix(new_deploy.session, stale_state, "aws_security_group.app")

    assert result.trusted is False
    assert any("not found in aws" in r.lower() for r in result.reasons), result.reasons


def test_inline_ssh_matches_group_while_manual_rule_is_unmanaged(tmp_path: Path) -> None:
    code = tmp_path / "code"
    shutil.copytree(DEMO_TF, code)
    text = (code / "main.tf").read_text(encoding="utf-8")
    # Remove separate app_ssh_public rule and put inline SSH rule inside aws_security_group.app
    start = text.index('resource "aws_security_group_rule" "app_ssh_public"')
    end = text.index("}\n", start) + 2
    text = text[:start] + text[end:]
    text = text.replace(
        'resource "aws_security_group" "app" {\n'
        '  name        = "app"\n'
        '  description = "Application security group"\n'
        "  vpc_id      = aws_vpc.main.id",
        'resource "aws_security_group" "app" {\n'
        '  name        = "app"\n'
        '  description = "Application security group"\n'
        "  vpc_id      = aws_vpc.main.id\n"
        "  ingress {\n"
        '    protocol    = "tcp"\n'
        "    from_port   = 22\n"
        "    to_port     = 22\n"
        '    cidr_blocks = ["0.0.0.0/0"]\n'
        "  }",
    )
    # Remove separate egress rule too (inline + separate cannot mix on the same SG in DAIL)
    eg_start = text.index('resource "aws_security_group_rule" "app_egress_all"')
    eg_end = text.index("}\n", eg_start) + 2
    text = text[:eg_start] + text[eg_end:]
    text = text.replace(
        "  ingress {\n"
        '    protocol    = "tcp"\n'
        "    from_port   = 22\n"
        "    to_port     = 22\n"
        '    cidr_blocks = ["0.0.0.0/0"]\n'
        "  }",
        "  ingress {\n"
        '    protocol    = "tcp"\n'
        "    from_port   = 22\n"
        "    to_port     = 22\n"
        '    cidr_blocks = ["0.0.0.0/0"]\n'
        "  }\n"
        "  egress {\n"
        '    protocol    = "-1"\n'
        "    from_port   = 0\n"
        "    to_port     = 0\n"
        '    cidr_blocks = ["0.0.0.0/0"]\n'
        "  }",
    )
    (code / "main.tf").write_text(text, encoding="utf-8")

    with mock_aws():
        deployed = simulated_deploy(code, state_dir=tmp_path / "state")
        ec2 = deployed.session.client("ec2", region_name=deployed.region)
        app_sg_id = deployed.resource_ids["aws_security_group.app"]
        # Add a manual open SSH rule with a different source (::/0) directly in fake AWS
        ec2.authorize_security_group_ingress(
            GroupId=app_sg_id,
            IpPermissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
                }
            ],
        )
        scan = scan_aws(deployed.session)
        smap = load_state_map(deployed.state_path)
        # Call match_findings WITHOUT inline_rule_groups
        matched, _ = match_findings(scan, smap, code)

    inline_hits = [m for m in matched if m.status == "matched"]
    manual_hits = [m for m in matched if m.status == "unmanaged"]
    assert len(inline_hits) == 1, matched
    assert inline_hits[0].address == "aws_security_group.app"
    assert len(manual_hits) == 1, matched
    assert "Not managed by Terraform" in manual_hits[0].message
