"""Review fixes tests for Part B: fix guard blocks widening across all security groups."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from cloudspartanx.fixer import check_ssh_extra_guard

REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO_TF = REPO_ROOT / "demo" / "terraform"


def _make_fixed_copy(dst: Path) -> Path:
    shutil.copytree(DEMO_TF, dst)
    text = (dst / "main.tf").read_text(encoding="utf-8")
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
        "  ingress     = []",
    )
    (dst / "main.tf").write_text(text, encoding="utf-8")
    return dst


@pytest.mark.parametrize(
    ("rule_name", "rule_hcl"),
    [
        (
            "db_5432_half_internet",
            'resource "aws_security_group_rule" "db_5432_half_internet" {\n'
            '  type              = "ingress"\n'
            '  protocol          = "tcp"\n'
            "  from_port         = 5432\n"
            "  to_port           = 5432\n"
            '  cidr_blocks       = ["0.0.0.0/1"]\n'
            "  security_group_id = aws_security_group.db.id\n"
            "}\n",
        ),
        (
            "app_rdp_world",
            'resource "aws_security_group_rule" "app_rdp_world" {\n'
            '  type              = "ingress"\n'
            '  protocol          = "tcp"\n'
            "  from_port         = 3389\n"
            "  to_port           = 3389\n"
            '  cidr_blocks       = ["0.0.0.0/0"]\n'
            "  security_group_id = aws_security_group.app.id\n"
            "}\n",
        ),
        (
            "db_ssh_half_internet",
            'resource "aws_security_group_rule" "db_ssh_half_internet" {\n'
            '  type              = "ingress"\n'
            '  protocol          = "tcp"\n'
            "  from_port         = 22\n"
            "  to_port           = 22\n"
            '  cidr_blocks       = ["0.0.0.0/1"]\n'
            "  security_group_id = aws_security_group.db.id\n"
            "}\n",
        ),
    ],
)
def test_guard_blocks_widening_on_any_group(
    tmp_path: Path, rule_name: str, rule_hcl: str
) -> None:
    cand = _make_fixed_copy(tmp_path / "cand")
    main_tf = cand / "main.tf"
    text = main_tf.read_text(encoding="utf-8")
    if "app_rdp_world" in rule_name:
        text = text.replace("  ingress     = []\n", "", 1)
    text += "\n" + rule_hcl
    main_tf.write_text(text, encoding="utf-8")

    ok, violations = check_ssh_extra_guard(cand, "aws_security_group.app", old_dir=DEMO_TF)
    assert not ok, f"guard unexpectedly accepted {rule_name}"
    assert any(rule_name in v for v in violations), violations
