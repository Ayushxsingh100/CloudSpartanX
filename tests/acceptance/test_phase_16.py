"""Phase 16: fewer honest "Not checked", changes inside modules, and state-to-code links.

Every expected answer is worked out by hand from the small code written here.
"""

from __future__ import annotations

import json


def _folder(path, files):
    for name, text in files.items():
        target = path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="\n")
    return path


def _check(csx, tmp_path, old, new):
    one = _folder(tmp_path / "old", old)
    two = _folder(tmp_path / "new", new)
    code, out = csx("check", "--old", one, "--new", two)
    return code, out, out.splitlines()[0]


GROUP = 'resource "aws_security_group" "web" {\n  name = "web"\n}\n'
# Inbound and outbound rules that share the name "this", and an output of the whole set.
RULES = """variable "cidr" {
  type = string
}
resource "aws_vpc_security_group_ingress_rule" "this" {
  for_each          = { ssh = var.cidr }
  security_group_id = aws_security_group.web.id
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
  cidr_ipv4         = each.value
}
resource "aws_vpc_security_group_egress_rule" "this" {
  for_each          = { all = "0.0.0.0/0" }
  security_group_id = aws_security_group.web.id
  ip_protocol       = "-1"
  cidr_ipv4         = each.value
}
output "rules" {
  value = aws_vpc_security_group_ingress_rule.this
}
"""


def _module_sg(cidr):
    return {
        "main.tf": f'module "sg" {{\n  source = "./modules/sg"\n  cidr   = {cidr}\n}}\n',
        "modules/sg/main.tf": GROUP + RULES,
    }


def test_16_01_a_reference_to_a_whole_set_of_rules_is_checked(csx, tmp_path):
    safe = _check(csx, tmp_path / "a", _module_sg('"10.0.0.0/8"'), _module_sg('"10.0.0.0/8"'))
    assert (safe[0], safe[2]) == (0, "Result: PASS")
    bad = _check(csx, tmp_path / "b", _module_sg('"10.0.0.0/8"'), _module_sg('"0.0.0.0/0"'))
    assert (bad[0], bad[2]) == (1, "Result: BLOCK")
    assert 'this["ssh"]' in bad[1] and "22" in bad[1]


def _exclusive(cidr):
    return {
        "main.tf": GROUP
        + RULES.replace('variable "cidr" {\n  type = string\n}\n', "").replace("var.cidr", cidr)
        + """resource "aws_vpc_security_group_rules_exclusive" "web" {
  security_group_id = aws_security_group.web.id
  ingress_rule_ids  = [for r in aws_vpc_security_group_ingress_rule.this : r.id]
  egress_rule_ids   = [for r in aws_vpc_security_group_egress_rule.this : r.id]
}
"""
    }


def test_16_02_an_unchanged_exclusive_rule_list_no_longer_stops_the_check(csx, tmp_path):
    safe = _check(csx, tmp_path / "a", _exclusive('"10.0.0.0/8"'), _exclusive('"10.0.0.0/8"'))
    assert (safe[0], safe[2]) == (0, "Result: PASS")
    bad = _check(csx, tmp_path / "b", _exclusive('"10.0.0.0/8"'), _exclusive('"0.0.0.0/0"'))
    assert (bad[0], bad[2]) == (1, "Result: BLOCK")
    assert "0.0.0.0/0" in bad[1]
    # A change of the list itself is not judged by any rule, so it is not a Pass.
    changed = _exclusive('"10.0.0.0/8"')
    changed["main.tf"] = changed["main.tf"].replace(
        "egress_rule_ids   = [for r in aws_vpc_security_group_egress_rule.this : r.id]",
        "egress_rule_ids   = []",
    )
    other = _check(csx, tmp_path / "c", _exclusive('"10.0.0.0/8"'), changed)
    assert (other[0], other[2]) == (2, "Result: NOT_CHECKED")


def _default_group(cidr, extra=""):
    return {
        "main.tf": extra
        + 'resource "aws_vpc" "main" {\n  cidr_block = "10.0.0.0/16"\n}\n'
        + 'resource "aws_default_security_group" "d" {\n'
        + "  vpc_id = aws_vpc.main.id\n"
        + "  ingress {\n"
        + '    protocol    = "tcp"\n'
        + "    from_port   = 22\n"
        + "    to_port     = 22\n"
        + f"    cidr_blocks = [{cidr}]\n"
        + "  }\n}\n"
    }


def test_16_03_the_default_security_group_is_judged_like_a_security_group(csx, tmp_path):
    inside = _default_group('"10.0.0.0/8"')
    safe = _check(csx, tmp_path / "a", inside, inside)
    assert (safe[0], safe[2]) == (0, "Result: PASS")
    bad = _check(csx, tmp_path / "b", inside, _default_group('"0.0.0.0/0"'))
    assert (bad[0], bad[2]) == (1, "Result: BLOCK")
    assert "aws_default_security_group.d" in bad[1] and "csxdefault" not in bad[1]


def test_16_04_a_value_that_is_really_unknown_stays_not_checked(csx, tmp_path):
    unknown = 'variable "where" {\n  type = string\n}\n'
    module = _module_sg("var.where")
    module["main.tf"] = unknown + module["main.tf"]
    one = _check(csx, tmp_path / "a", _module_sg('"10.0.0.0/8"'), module)
    listed = _exclusive("var.where")
    listed["main.tf"] = unknown + listed["main.tf"]
    two = _check(csx, tmp_path / "b", _exclusive('"10.0.0.0/8"'), listed)
    three = _check(
        csx,
        tmp_path / "c",
        _default_group('"10.0.0.0/8"'),
        _default_group("var.where", unknown),
    )
    assert [r[0] for r in (one, two, three)] == [2, 2, 2]
    assert {r[2] for r in (one, two, three)} == {"Result: NOT_CHECKED"}
    # The number of inbound rules is unknown: they must not quietly become no rules.
    many = _exclusive('"10.0.0.0/8"')
    many["main.tf"] = 'variable "m" {\n  type = map(string)\n}\n' + many["main.tf"].replace(
        '{ ssh = "10.0.0.0/8" }', "var.m"
    )
    four = _check(csx, tmp_path / "d", _exclusive('"10.0.0.0/8"'), many)
    assert (four[0], four[2]) == (2, "Result: NOT_CHECKED")


SERVER = """variable "n" {
  type = number
}
variable "kind" {
  type    = string
  default = "t3.micro"
}
variable "disk" {
  type = number
}
resource "aws_instance" "app" {
  count         = var.n
  ami           = "ami-12345678"
  instance_type = var.kind
  root_block_device {
    volume_size = var.disk
    encrypted   = true
  }
}
"""


def _call(name="web", count="2", disk="20"):
    return (
        f'module "{name}" {{\n  source = "./modules/web"\n'
        f"  n      = {count}\n  disk   = {disk}\n}}\n"
    )


def _change(csx, tmp_path, label, main, request, server=SERVER):
    files = {"main.tf": main, "modules/web/main.tf": server}
    folder = _folder(tmp_path / label / "code", files)
    output = tmp_path / label / "out"
    code, out = csx("change", "--code", folder, "--request", request, "--output", output)
    kept = all((folder / n).read_text(encoding="utf-8") == t for n, t in files.items())
    patch = output / "patch.diff"
    return code, out, patch.read_text(encoding="utf-8") if patch.is_file() else "", kept


def test_16_05_change_works_for_a_server_inside_a_module(csx, tmp_path):
    number = _change(csx, tmp_path, "a", _call(), "set count to 3")
    assert number[0] == 0 and "change count of module.web.aws_instance.app from 2 to 3" in number[1]
    assert "+++ b/main.tf" in number[2] and "+  n      = 3" in number[2] and number[3]
    size = _change(csx, tmp_path, "b", _call(), "change the type to t3.small")
    assert size[0] == 0 and "+++ b/modules/web/main.tf" in size[2]
    assert '+  default = "t3.small"' in size[2]
    disk = _change(csx, tmp_path, "c", _call(), "set the disk to 50 GB")
    assert disk[0] == 0 and "-  disk   = 20" in disk[2] and "+  disk   = 50" in disk[2]


def test_16_06_a_shared_module_or_an_outside_value_is_asked_about(csx, tmp_path):
    two = _change(
        csx,
        tmp_path,
        "a",
        _call() + _call("other"),
        "set module.web.aws_instance.app count to 3",
    )
    assert two[0] == 2 and two[1].startswith("Question: 2 places use the module of module.web")
    assert two[2] == "" and two[3]
    outside = _change(
        csx,
        tmp_path,
        "b",
        'variable "d" {\n  default = 20\n}\n' + _call(disk="var.d"),
        "set the disk to 50 GB",
    )
    assert outside[0] == 2 and "comes from outside, from var.d" in outside[1]
    assert outside[2] == "" and outside[3]


LAYOUT = {
    "main.tf": (
        'module "web" {\n  source = "./modules/web"\n  count  = 2\n}\n'
        'resource "aws_s3_bucket" "logs" {\n  bucket = "logs"\n}\n'
    ),
    "modules/web/main.tf": (
        'resource "aws_instance" "app" {\n'
        '  for_each      = { a = "t3.micro" }\n'
        '  ami           = "ami-12345678"\n'
        "  instance_type = each.value\n"
        "}\n"
    ),
}


def _state(path, rows):
    resources = [
        {
            "mode": "managed",
            "type": rtype,
            "name": name,
            **({"module": module} if module else {}),
            "instances": [
                {
                    **({"index_key": key} if key is not None else {}),
                    "attributes": {"id": aws_id, "password": "Hunter2-secret-value"},
                }
            ],
        }
        for module, rtype, name, key, aws_id in rows
    ]
    path.write_text(json.dumps({"version": 4, "resources": resources}), encoding="utf-8")
    return path


def test_16_07_impact_shows_address_file_and_line(csx, tmp_path):
    folder = _folder(tmp_path / "code", LAYOUT)
    state = _state(
        tmp_path / "s.tfstate",
        [
            ("module.web[0]", "aws_instance", "app", "a", "i-aaa111"),
            ("module.web[1]", "aws_instance", "app", "a", "i-bbb222"),
            ("", "aws_s3_bucket", "logs", None, "logs"),
        ],
    )
    code, out = csx("impact", "--state", state, "--code", folder)
    assert code == 0
    assert 'module.web[0].aws_instance.app["a"]  modules/web/main.tf:1' in out
    assert 'module.web[1].aws_instance.app["a"]  modules/web/main.tf:1' in out
    assert "aws_s3_bucket.logs  main.tf:5" in out
    snapshot = tmp_path / "snap.json"
    record = {"key": "ec2:i-aaa111", "aws_id": "i-aaa111", "service": "ec2"}
    snapshot.write_text(
        json.dumps({"schema": "cloudspartanx-snapshot-1", "resources": [record], "coverage": {}}),
        encoding="utf-8",
    )
    code, out = csx(
        "impact",
        "--snapshot",
        snapshot,
        "--resource",
        "ec2:i-aaa111",
        "--state",
        state,
        "--code",
        folder,
    )
    assert code == 0
    assert 'ec2:i-aaa111 module.web[0].aws_instance.app["a"]  modules/web/main.tf:1' in out


def test_16_08_no_state_value_is_printed_and_doubt_is_said(csx, tmp_path):
    folder = _folder(tmp_path / "code", LAYOUT)
    state = _state(
        tmp_path / "s.tfstate",
        [
            ("", "aws_s3_bucket", "logs", None, "shared-bucket"),
            ("", "aws_s3_bucket", "copy", None, "shared-bucket"),
            ("", "aws_sqs_queue", "gone", None, "queue-777"),
        ],
    )
    code, out = csx("impact", "--state", state, "--code", folder)
    assert code == 0
    assert "Hunter2" not in out and "shared-bucket" not in out and "queue-777" not in out
    assert "aws_sqs_queue.gone  not in the code" in out
    assert "aws_s3_bucket.logs  Not checked: the same ID is also at aws_s3_bucket.copy" in out
    assert "aws_s3_bucket.copy  Not checked: the same ID is also at aws_s3_bucket.logs" in out
