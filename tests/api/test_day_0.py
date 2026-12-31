"""Phase 0 of the day run: no change passes that nothing judged."""

import json
import shutil
import subprocess
import sys
from pathlib import Path

from cloudspartanx.checker import _allowed_attrs_for
from cloudspartanx.pass_table import PASS_CHANGES

ROOT = Path(__file__).resolve().parents[2]

BASE = """
resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}
resource "aws_subnet" "a" {
  vpc_id                  = aws_vpc.main.id
  cidr_block              = "10.0.1.0/24"
  availability_zone       = "us-east-1a"
  map_public_ip_on_launch = false
}
resource "aws_internet_gateway" "gw" {
  vpc_id = aws_vpc.main.id
}
resource "aws_route_table" "main" {
  vpc_id = aws_vpc.main.id
}
resource "aws_route_table_association" "a" {
  subnet_id      = aws_subnet.a.id
  route_table_id = aws_route_table.main.id
}
resource "aws_security_group" "app" {
  name   = "app"
  vpc_id = aws_vpc.main.id
}
resource "aws_security_group_rule" "app_web" {
  type              = "ingress"
  protocol          = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_blocks       = ["10.0.0.0/8"]
  security_group_id = aws_security_group.app.id
}
resource "aws_security_group_rule" "app_out" {
  type              = "egress"
  protocol          = "tcp"
  from_port         = 5432
  to_port           = 5432
  cidr_blocks       = ["10.0.0.0/16"]
  security_group_id = aws_security_group.app.id
}
resource "aws_security_group" "db" {
  name   = "db"
  vpc_id = aws_vpc.main.id
}
resource "aws_security_group_rule" "db_from_app" {
  type                     = "ingress"
  protocol                 = "tcp"
  from_port                = 5432
  to_port                  = 5432
  source_security_group_id = aws_security_group.app.id
  security_group_id        = aws_security_group.db.id
}
resource "aws_security_group" "admin" {
  name   = "admin"
  vpc_id = aws_vpc.main.id
  ingress {
    protocol    = "tcp"
    from_port   = 3389
    to_port     = 3389
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_security_group" "spare" {
  name   = "spare"
  vpc_id = aws_vpc.main.id
  ingress {
    protocol    = "tcp"
    from_port   = 443
    to_port     = 443
    cidr_blocks = ["192.168.0.0/16"]
  }
}
resource "aws_instance" "web" {
  ami                    = "ami-12345678"
  instance_type          = "t3.micro"
  subnet_id              = aws_subnet.a.id
  vpc_security_group_ids = [aws_security_group.app.id]
}
resource "aws_db_instance" "db" {
  engine                 = "postgres"
  instance_class         = "db.t3.micro"
  storage_encrypted      = true
  publicly_accessible    = false
  vpc_security_group_ids = [aws_security_group.db.id]
}
"""

WEB_GROUPS = "vpc_security_group_ids = [aws_security_group.app.id]"
DB_GROUPS = "vpc_security_group_ids = [aws_security_group.db.id]"


def _folders(tmp_path: Path, old: str, new: str, name: str = "c") -> tuple[Path, Path]:
    made = []
    for side, text in (("old", old), ("new", new)):
        folder = tmp_path / name / side
        folder.mkdir(parents=True)
        (folder / "main.tf").write_text(text, encoding="utf-8", newline="\n")
        made.append(folder)
    return made[0], made[1]


def _set(text: str, address: str, name: str, value: str) -> str:
    """The code with one argument of one resource set to a value."""
    kind, label = address.split(".")
    head = f'resource "{kind}" "{label}" {{\n'
    start = text.index(head) + len(head)
    end = text.index("\n}", start)
    lines = text[start:end].split("\n")
    kept = [li for li in lines if not li.startswith(f"  {name} ") or li.endswith("{")]
    return text[:start] + "\n".join([f"  {name} = {value}", *kept]) + text[end:]


def _args(tmp_path: Path, old: str, new: str, name: str = "c") -> list[object]:
    before, after = _folders(tmp_path, old, new, name)
    return ["--old", before, "--new", after]


def test_0_01_database_settings_that_nothing_judges(csx, tmp_path):
    changes = {
        "engine": '"mysql"',
        "identifier": '"other"',
        "db_subnet_group_name": '"elsewhere"',
        "port": "6000",
    }
    for name, value in changes.items():
        new = _set(BASE, "aws_db_instance.db", name, value)
        code, text = csx("check", *_args(tmp_path, BASE, new, name))
        assert code in (1, 2), text
        assert "Result: PASS" not in text
        assert code == 1 or f"aws_db_instance.db.{name}" in text


def test_0_02_database_security_groups(csx, tmp_path):
    def moved(groups, name):
        new = BASE.replace(DB_GROUPS, f"vpc_security_group_ids = {groups}")
        return csx("check", *_args(tmp_path, BASE, new, name))

    code, text = moved("[aws_security_group.db.id, aws_security_group.spare.id]", "wider")
    assert code == 2 and "aws_db_instance.db.vpc_security_group_ids" in text
    assert "port 443 from 192.168.0.0/16" in text
    code, text = moved('["sg-0123456789abcdef0"]', "outside")
    assert code == 2 and "not every group and rule" in text
    code, text = moved("[aws_security_group.missing.id]", "missing")
    assert code != 0 and "Result: PASS" not in text
    narrow = BASE + """
resource "aws_security_group" "none" {
  name   = "none"
  vpc_id = aws_vpc.main.id
}
"""
    new = narrow.replace(DB_GROUPS, "vpc_security_group_ids = [aws_security_group.none.id]")
    code, text = csx("check", *_args(tmp_path, narrow, new, "narrow"))
    assert "vpc_security_group_ids" not in text, text
    assert code == 1, "the app loses its database, so the connection rule blocks"
    same = BASE.replace(
        DB_GROUPS,
        "vpc_security_group_ids = [aws_security_group.db.id, aws_security_group.none2.id]",
    )
    extra = 'resource "aws_security_group" "none2" {\n  vpc_id = aws_vpc.main.id\n}\n'
    code, text = csx("check", *_args(tmp_path, BASE + extra, same + extra, "same"))
    assert code == 0 and "Result: PASS" in text, text


def test_0_03_server_moved_into_other_groups(csx, tmp_path):
    new = BASE.replace(WEB_GROUPS, "vpc_security_group_ids = [aws_security_group.admin.id]")
    code, text = csx("check", *_args(tmp_path, BASE, new))
    assert code != 0 and "Result: PASS" not in text
    assert "port 3389 from 0.0.0.0/0" in text
    both = "[aws_security_group.app.id, aws_security_group.spare.id]"
    new = BASE.replace(WEB_GROUPS, f"vpc_security_group_ids = {both}")
    code, text = csx("check", *_args(tmp_path, BASE, new, "spare"))
    assert code == 2 and "port 443 from 192.168.0.0/16" in text


def test_0_04_server_address_subnet_and_public_address(csx, tmp_path):
    changes = {
        "private_ip": '"10.0.1.10"',
        "subnet_id": "aws_subnet.b.id",
        "associate_public_ip_address": "true",
    }
    subnet = (
        'resource "aws_subnet" "b" {\n  vpc_id = aws_vpc.main.id\n  cidr_block = "10.0.2.0/24"\n}\n'
    )
    for name, value in changes.items():
        new = _set(BASE + subnet, "aws_instance.web", name, value)
        code, text = csx("check", *_args(tmp_path, BASE + subnet, new, name))
        assert code != 0 and f"aws_instance.web.{name}" in text, text
        assert "AWS would replace the server" in text


def test_0_05_every_pass_is_in_the_table(csx, tmp_path):
    examples = {
        "aws_vpc": "aws_vpc.main",
        "aws_subnet": "aws_subnet.a",
        "aws_internet_gateway": "aws_internet_gateway.gw",
        "aws_route_table": "aws_route_table.main",
        "aws_route_table_association": "aws_route_table_association.a",
        "aws_security_group": "aws_security_group.app",
        "aws_security_group_rule": "aws_security_group_rule.app_web",
        "aws_instance": "aws_instance.web",
        "aws_db_instance": "aws_db_instance.db",
    }
    assert set(examples) == set(PASS_CHANGES) and all(PASS_CHANGES[t] for t in ("aws_instance",))
    wrong = []
    for kind, address in examples.items():
        for name in sorted(_allowed_attrs_for(kind) | {"tags"}):
            value = '{ Name = "x" }' if name == "tags" else '"changed-value"'
            new = _set(BASE, address, name, value)
            code, text = csx("check", *_args(tmp_path, BASE, new, f"{kind}-{name}"))
            if code == 0 and name not in PASS_CHANGES[kind]:
                wrong.append(f"{kind}.{name}")
    assert wrong == []
    for kind, address in examples.items():
        inbound = _set(BASE, address, "route", "[]")
        code, text = csx("check", *_args(tmp_path, BASE, inbound, f"{kind}-route-list"))
        assert code != 0 or "route" in PASS_CHANGES[kind], text


def test_0_06_nothing_good_is_lost(csx, tmp_path):
    public = BASE.replace("publicly_accessible    = false", "publicly_accessible    = true")
    code, text = csx("check", *_args(tmp_path, public, BASE, "repair"))
    assert code == 0 and "publicly_accessible: true to false" in text, text
    code, text = csx(
        "check", *_args(tmp_path, BASE, BASE.replace('"t3.micro"', '"t3.small"'), "type")
    )
    assert code == 0 and "t3.micro to t3.small" in text, text
    one, two = (_set(BASE, "aws_instance.web", "count", n) for n in ("1", "2"))
    code, text = csx("check", *_args(tmp_path, one, two, "count"))
    assert code == 0 and "servers 1 to 2" in text, text
    guide = (ROOT / "docs" / "USER_GUIDE.md").read_text(encoding="utf-8")
    assert "private_ip" in guide and "may be a Pass" in guide


def test_website_checker_has_every_module_it_imports(tmp_path):
    subprocess.run([shutil.which("node"), "web/scripts/build-checker.mjs"], cwd=ROOT, check=True)
    files = json.loads((ROOT / "web" / "public" / "checker.json").read_text(encoding="utf-8"))
    for name, text in files["files"].items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    run = "import sys; sys.path.insert(0, '.'); import driver, cloudspartanx.cost; "
    run += f"print(driver.check_texts({BASE!r}, {BASE!r}))"
    done = subprocess.run(
        [sys.executable, "-I", "-S", "-c", run], cwd=tmp_path, capture_output=True, text=True
    )
    assert done.returncode == 0, done.stderr[-1500:]
    assert json.loads(done.stdout)["outcome"] in ("PASS", "BLOCK", "NOT_CHECKED")
