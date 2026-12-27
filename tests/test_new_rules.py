"""Step 7a test: newer security group rule types (1 case, all assertions)."""

from __future__ import annotations

import shutil
from pathlib import Path

from moto import mock_aws

from cloudspartanx.checker import BLOCK, PASS, check_folders
from cloudspartanx.fake_aws import simulated_deploy
from cloudspartanx.scan import match_findings, scan_aws
from cloudspartanx.state_map import load_state_map

REPO_ROOT = Path(__file__).resolve().parents[1]
CANONICAL = REPO_ROOT / "engine" / "fixtures" / "canonical_regression"
PATCH_SAFE = CANONICAL / "patch_safe"


def _copy_tf(src: Path, dst: Path) -> Path:
    dst.mkdir(parents=True, exist_ok=True)
    for p in src.iterdir():
        if p.is_file() and (p.name.endswith(".tf") or p.name == ".terraform.lock.hcl"):
            shutil.copyfile(p, dst / p.name)
    return dst


def _replace_block(text: str, header: str, new_block: str) -> str:
    start = text.index(header)
    end = text.index("}\n", start) + 2
    return text[:start] + new_block + text[end:]


def test_newer_sg_rule_types_check_and_scan(tmp_path: Path) -> None:
    base = _copy_tf(PATCH_SAFE, tmp_path / "base")

    # 1. Newer type opens SSH to 0.0.0.0/0 -> BLOCK
    open_ssh = _copy_tf(base, tmp_path / "open_ssh")
    t = (open_ssh / "main.tf").read_text(encoding="utf-8").replace("  ingress     = []\n", "", 1)
    t += (
        '\nresource "aws_vpc_security_group_ingress_rule" "ssh_open" {\n'
        "  security_group_id = aws_security_group.app.id\n"
        '  ip_protocol       = "tcp"\n'
        "  from_port         = 22\n"
        "  to_port           = 22\n"
        '  cidr_ipv4         = "0.0.0.0/0"\n'
        "}\n"
    )
    (open_ssh / "main.tf").write_text(t, encoding="utf-8")
    r_open = check_folders(base, open_ssh)
    assert r_open.outcome == BLOCK, r_open.format_plain()

    # 2. Newer type allows SSH from 10.0.0.0/8 -> PASS
    priv_ssh = _copy_tf(base, tmp_path / "priv_ssh")
    t2 = (priv_ssh / "main.tf").read_text(encoding="utf-8").replace("  ingress     = []\n", "", 1)
    t2 += (
        '\nresource "aws_vpc_security_group_ingress_rule" "ssh_priv" {\n'
        "  security_group_id = aws_security_group.app.id\n"
        '  ip_protocol       = "tcp"\n'
        "  from_port         = 22\n"
        "  to_port           = 22\n"
        '  cidr_ipv4         = "10.0.0.0/8"\n'
        "}\n"
    )
    (priv_ssh / "main.tf").write_text(t2, encoding="utf-8")
    r_priv = check_folders(base, priv_ssh)
    assert r_priv.outcome == PASS, r_priv.format_plain()

    # 3. All protocols without ports from 0.0.0.0/0 -> BLOCK
    all_proto = _copy_tf(base, tmp_path / "all_proto")
    t3 = (all_proto / "main.tf").read_text(encoding="utf-8").replace("  ingress     = []\n", "", 1)
    t3 += (
        '\nresource "aws_vpc_security_group_ingress_rule" "all_in" {\n'
        "  security_group_id = aws_security_group.app.id\n"
        '  ip_protocol       = "-1"\n'
        '  cidr_ipv4         = "0.0.0.0/0"\n'
        "}\n"
    )
    (all_proto / "main.tf").write_text(t3, encoding="utf-8")
    r_all = check_folders(base, all_proto)
    assert r_all.outcome == BLOCK, r_all.format_plain()

    # 4. app_to_db_5432 rewritten as the newer type -> PASS
    db_new = _copy_tf(base, tmp_path / "db_new")
    t4 = (db_new / "main.tf").read_text(encoding="utf-8")
    t4 = _replace_block(
        t4,
        'resource "aws_security_group_rule" "app_to_db_5432"',
        'resource "aws_vpc_security_group_ingress_rule" "app_to_db_5432" {\n'
        "  security_group_id            = aws_security_group.db.id\n"
        '  ip_protocol                  = "tcp"\n'
        "  from_port                    = 5432\n"
        "  to_port                      = 5432\n"
        "  referenced_security_group_id = aws_security_group.app.id\n"
        "}\n",
    )
    (db_new / "main.tf").write_text(t4, encoding="utf-8")
    r_rewrite = check_folders(base, db_new)
    assert r_rewrite.outcome == PASS, r_rewrite.format_plain()

    # 5. And then deleted -> BLOCK
    db_del = _copy_tf(db_new, tmp_path / "db_del")
    t5 = (db_del / "main.tf").read_text(encoding="utf-8")
    t5 = _replace_block(
        t5,
        'resource "aws_vpc_security_group_ingress_rule" "app_to_db_5432"',
        "",
    )
    t5 = t5.replace(
        'resource "aws_security_group" "db" {\n'
        '  name        = "db"\n'
        '  description = "Database security group"\n'
        "  vpc_id      = aws_vpc.main.id\n"
        "  egress      = []",
        'resource "aws_security_group" "db" {\n'
        '  name        = "db"\n'
        '  description = "Database security group"\n'
        "  vpc_id      = aws_vpc.main.id\n"
        "  ingress     = []\n"
        "  egress      = []",
    )
    (db_del / "main.tf").write_text(t5, encoding="utf-8")
    r_del = check_folders(db_new, db_del)
    assert r_del.outcome == BLOCK, r_del.format_plain()
    assert "INV-FUNC-001" in r_del.format_plain()

    # 6. Scan finding points to the newer type's real address
    with mock_aws():
        deployed = simulated_deploy(open_ssh, state_dir=tmp_path / "state")
        scan = scan_aws(deployed.session)
        smap = load_state_map(deployed.state_path)
        matched, _ = match_findings(scan, smap, open_ssh)

    assert len(matched) == 1, matched
    assert matched[0].status == "matched"
    assert matched[0].address == "aws_vpc_security_group_ingress_rule.ssh_open"
