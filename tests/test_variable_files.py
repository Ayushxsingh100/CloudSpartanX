"""A value in a ``.tfvars`` file must never lead to a Pass, also when modules are expanded."""

from __future__ import annotations

from pathlib import Path

import pytest

from cloudspartanx.checker import NOT_CHECKED, PASS, check_folders

_BASE = """variable "c" {
  default = "10.0.0.0/8"
}
resource "aws_vpc" "m" {
  cidr_block = "10.0.0.0/16"
}
resource "aws_security_group" "a" {
  name   = "a"
  vpc_id = aws_vpc.m.id
}
"""
_RULE = """resource "aws_security_group_rule" "r" {
  type              = "ingress"
  security_group_id = aws_security_group.a.id
  cidr_blocks       = [%s]
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
}
"""
_NEW_RULE = """resource "aws_vpc_security_group_ingress_rule" "r" {
  security_group_id = aws_security_group.a.id
  cidr_ipv4         = var.c
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
}
"""
_MODULE = {
    "main.tf": _BASE.split("resource")[0] + 'module "s" {\n  source = "./s"\n  c      = var.c\n}\n',
    "s/main.tf": 'variable "c" {}\n' + _BASE.split("}\n", 1)[1] + _RULE % "var.c",
}
_OPEN = 'c = "0.0.0.0/0"\n'


def _folder(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


@pytest.mark.parametrize(
    "code", [{"main.tf": _BASE + _NEW_RULE}, _MODULE], ids=["newer_rule_type", "module"]
)
def test_changed_variable_file_is_seen_in_expanded_folders(
    tmp_path: Path, code: dict[str, str]
) -> None:
    old = _folder(tmp_path / "old", code)
    assert check_folders(old, _folder(tmp_path / "same", code)).outcome == PASS
    new = _folder(tmp_path / "new", {**code, "terraform.tfvars": _OPEN})
    report = check_folders(old, new)
    assert report.outcome == NOT_CHECKED
    assert any("terraform.tfvars" in item for item in report.not_checked)


@pytest.mark.parametrize("name", ["terraform.tfvars", "prod.tfvars"])
def test_code_that_uses_a_value_from_a_variable_file_is_not_a_pass(
    tmp_path: Path, name: str
) -> None:
    old = _folder(tmp_path / "old", {"main.tf": _BASE + _RULE % '"10.1.0.0/16"', name: _OPEN})
    new = _folder(tmp_path / "new", {"main.tf": _BASE + _RULE % "var.c", name: _OPEN})
    report = check_folders(old, new)
    assert report.outcome == NOT_CHECKED
    assert any("var.c" in item and name in item for item in report.not_checked)
