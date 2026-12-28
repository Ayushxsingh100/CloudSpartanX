"""Tests for for_each/count newer SG rules and module source allowlist (Part C)."""

from __future__ import annotations

from pathlib import Path

import pytest

from cloudspartanx.checker import BLOCK, NOT_CHECKED, PASS, check_folders
from cloudspartanx.expand import expand_folder
from cloudspartanx.modules_dl import ModuleSourceRefusedError, check_module_source

BASE_VPC = """
resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}
resource "aws_security_group" "app" {
  name   = "app"
  vpc_id = aws_vpc.main.id
}
"""


def test_known_map_gives_right_rules(tmp_path: Path) -> None:
    d = tmp_path / "cfg"
    d.mkdir()
    (d / "main.tf").write_text(
        BASE_VPC + """
locals {
  rules = {
    ssh_priv = { from = 22, to = 22, cidr = "10.0.0.0/8" }
    https    = { from = 443, to = 443, cidr = "0.0.0.0/0" }
  }
}
resource "aws_vpc_security_group_ingress_rule" "this" {
  for_each          = local.rules
  security_group_id = aws_security_group.app.id
  ip_protocol       = "tcp"
  from_port         = each.value.from
  to_port           = each.value.to
  cidr_ipv4         = each.value.cidr
}
""",
        encoding="utf-8",
    )
    exp = expand_folder(d)
    assert exp.has_transforms
    assert not exp.opaque
    real_addrs = {info.real_address for info in exp.address_map.values()}
    assert 'aws_vpc_security_group_ingress_rule.this["ssh_priv"]' in real_addrs
    assert 'aws_vpc_security_group_ingress_rule.this["https"]' in real_addrs
    report = check_folders(d, d)
    assert report.outcome == PASS, report.format_plain()


def test_open_ssh_hidden_in_one_entry_gives_block(tmp_path: Path) -> None:
    old = tmp_path / "old"
    new = tmp_path / "new"
    old.mkdir()
    new.mkdir()
    tpl = BASE_VPC + """
locals {
  rules = {
    a = { from = 22, to = 22, cidr = "10.0.0.0/8" }
    b = { from = 22, to = 22, cidr = "%s" }
  }
}
resource "aws_vpc_security_group_ingress_rule" "this" {
  for_each          = local.rules
  security_group_id = aws_security_group.app.id
  ip_protocol       = "tcp"
  from_port         = each.value.from
  to_port           = each.value.to
  cidr_ipv4         = each.value.cidr
}
"""
    (old / "main.tf").write_text(tpl % "10.1.0.0/16", encoding="utf-8")
    (new / "main.tf").write_text(tpl % "0.0.0.0/0", encoding="utf-8")
    assert check_folders(old, new).outcome == BLOCK


def test_unknown_key_or_value_stays_not_checked(tmp_path: Path) -> None:
    d = tmp_path / "cfg"
    d.mkdir()
    (d / "main.tf").write_text(
        BASE_VPC + """
variable "rules" {}
resource "aws_vpc_security_group_ingress_rule" "this" {
  for_each          = var.rules
  security_group_id = aws_security_group.app.id
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_ipv4         = "0.0.0.0/0"
}
""",
        encoding="utf-8",
    )
    assert check_folders(d, d).outcome == NOT_CHECKED


def test_null_port_with_protocol_minus_one_is_block(tmp_path: Path) -> None:
    d = tmp_path / "cfg"
    d.mkdir()
    (d / "main.tf").write_text(
        BASE_VPC + """
resource "aws_vpc_security_group_ingress_rule" "all" {
  security_group_id = aws_security_group.app.id
  ip_protocol       = "-1"
  from_port         = null
  to_port           = null
  cidr_ipv4         = "0.0.0.0/0"
}
""",
        encoding="utf-8",
    )
    assert check_folders(d, d).outcome == BLOCK


@pytest.mark.parametrize(
    ("source", "version"),
    [
        ("git::ssh://git@github.com/org/repo.git", None),
        ("file:///tmp/mod", None),
        ("ext::sh -c id", None),
        ("http://github.com/org/repo.git?ref=v1.0.0", None),
        ("https://token@github.com/org/repo.git?ref=v1.0.0", None),
        ("https://github.com/org/repo.git", None),
        ("terraform-aws-modules/vpc/aws", None),
    ],
)
def test_module_source_filter_refuses_forbidden_forms(source: str, version: str | None) -> None:
    with pytest.raises(ModuleSourceRefusedError):
        check_module_source(source, version)
