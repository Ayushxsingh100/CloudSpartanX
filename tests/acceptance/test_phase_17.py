"""Phase 17: more automatic fixes. Every expected answer is written by hand."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any


def _folder(tmp_path: Path, name: str, text: str) -> Path:
    folder = tmp_path / name
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "main.tf").write_text(text, encoding="utf-8", newline="\n")
    return folder


def _db(line: str) -> str:
    return (
        'resource "aws_db_instance" "db" {\n'
        '  engine            = "postgres"\n'
        "  storage_encrypted = true\n"
        f"  {line}\n"
        "}\n"
    )


def _key(line: str) -> str:
    return f'resource "aws_kms_key" "k" {{\n  description = "d"\n  {line}\n}}\n'


def _trail(line: str) -> str:
    return (
        'resource "aws_cloudtrail" "t" {\n'
        '  name           = "t"\n'
        '  s3_bucket_name = "logs"\n'
        f"  {line}\n"
        "}\n"
    )


def _port(source: str) -> str:
    return (
        'resource "aws_security_group" "web" {\n'
        '  name = "web"\n'
        "  ingress {\n"
        "    from_port   = 8080\n"
        "    to_port     = 8080\n"
        '    protocol    = "tcp"\n'
        f'    cidr_blocks = ["{source}"]\n'
        "  }\n"
        "}\n"
    )


BUCKET = 'resource "aws_s3_bucket" "b" {\n  bucket = "reports"\n}\n'
ENCRYPTION = (
    'resource "aws_s3_bucket_server_side_encryption_configuration" "b" {\n'
    "  bucket = aws_s3_bucket.b.id\n"
    "  rule {\n"
    "    apply_server_side_encryption_by_default {\n"
    '      sse_algorithm = "AES256"\n'
    "    }\n"
    "  }\n"
    "}\n"
)

# (name, unsafe code, safe code)
DIRECTIONS = [
    ("public", _db("publicly_accessible = true"), _db("publicly_accessible = false")),
    ("backups", _db("backup_retention_period = 0"), _db("backup_retention_period = 7")),
    ("protection", _db("deletion_protection = false"), _db("deletion_protection = true")),
    ("rotation", _key("enable_key_rotation = false"), _key("enable_key_rotation = true")),
    ("bucket", BUCKET, BUCKET + ENCRYPTION),
    ("trail", _trail("enable_logging = false"), _trail("enable_logging = true")),
    ("port", _port("0.0.0.0/0"), _port("10.1.0.0/16")),
]


def test_17_03_safe_is_pass_and_the_opposite_is_block(csx, tmp_path: Path) -> None:
    safe, opposite = {}, {}
    for name, unsafe_code, safe_code in DIRECTIONS:
        unsafe = _folder(tmp_path, f"{name}-unsafe", unsafe_code)
        good = _folder(tmp_path, f"{name}-safe", safe_code)
        code, out = csx("check", "--old", unsafe, "--new", good)
        safe[name] = (code, out.splitlines()[0])
        code, out = csx("check", "--old", good, "--new", unsafe)
        opposite[name] = (code, out.splitlines()[0])
    names = ["public", "backups", "protection", "rotation", "bucket", "trail", "port"]
    assert safe == {n: (0, "Result: PASS") for n in names}
    assert opposite == {n: (1, "Result: BLOCK") for n in names}


def test_17_04_safe_beside_dangerous_or_unclear(csx, tmp_path: Path) -> None:
    before = _key("enable_key_rotation = false")
    after = _key("enable_key_rotation = true")
    old = _folder(tmp_path, "old", before + _port("10.1.0.0/16"))
    new = _folder(tmp_path, "new", after + _port("0.0.0.0/0"))
    code, out = csx("check", "--old", old, "--new", new)
    assert (code, out.splitlines()[0]) == (1, "Result: BLOCK")
    assert "port 8080-8080 was closed to the internet" in out

    old = _folder(tmp_path, "old2", before)
    new = _folder(tmp_path, "new2", _key("enable_key_rotation = true\n  multi_region = true"))
    code, out = csx("check", "--old", old, "--new", new)
    assert (code, out.splitlines()[0]) == (2, "Result: NOT_CHECKED")
    assert "aws_kms_key.k" in out


def test_17_05_a_missing_value_is_the_provider_default(csx, tmp_path: Path) -> None:
    bare_db, bare_key, bare_trail = _db(""), _key(""), _trail("")
    cases = {
        # missing is false: writing true is safe, writing public true is not
        "protection_on": (bare_db, _db("deletion_protection = true")),
        "made_public": (bare_db, _db("publicly_accessible = true")),
        # missing is 0 days
        "backups_on": (bare_db, _db("backup_retention_period = 7")),
        "rotation_on": (bare_key, _key("enable_key_rotation = true")),
        # a trail logs by default
        "trail_off": (bare_trail, _trail("enable_logging = false")),
        # no certain default for an existing disk: never a Pass
        "disk": (
            'resource "aws_ebs_volume" "v" {\n  availability_zone = "us-east-1a"\n  size = 8\n}\n',
            'resource "aws_ebs_volume" "v" {\n  availability_zone = "us-east-1a"\n  size = 8\n'
            "  encrypted = true\n}\n",
        ),
    }
    said = {}
    for name, (old_code, new_code) in cases.items():
        old = _folder(tmp_path, f"{name}-old", old_code)
        new = _folder(tmp_path, f"{name}-new", new_code)
        said[name] = csx("check", "--old", old, "--new", new)
    results = {name: out.splitlines()[0] for name, (_, out) in said.items()}
    assert results == {
        "protection_on": "Result: PASS",
        "made_public": "Result: BLOCK",
        "backups_on": "Result: PASS",
        "rotation_on": "Result: PASS",
        "trail_off": "Result: BLOCK",
        "disk": "Result: NOT_CHECKED",
    }
    assert "true to false" not in said["protection_on"][1]
    assert "true (provider default) to false" in said["trail_off"][1]

    from cloudspartanx.safe_directions import SAFE_DIRECTIONS

    known = [d for d in SAFE_DIRECTIONS.values() if d.default is not None]
    assert len(known) == 6 and all(d.doc_url.startswith("https://") for d in known)


def _findings(tmp_path: Path, *items: tuple[str, str]) -> Path:
    doc = {
        "schema": "cloudspartanx-findings-1",
        "is_private": True,
        "not_checked_count": 0,
        "findings": [
            {"address": a, "type": t, "severity": "High", "file": "main.tf", "line": 1}
            for a, t in items
        ],
    }
    path = tmp_path / "findings.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _changes(out_dir: Path) -> dict[str, list[str]]:
    """The added and removed lines of every written patch, by the finding it repairs."""
    changes = {}
    for folder in sorted(out_dir.iterdir()):
        patch = (folder / "patch.diff").read_text(encoding="utf-8").splitlines()
        changes[folder.name.rsplit("-", 1)[0]] = [
            line[0] + line[1:].strip()
            for line in patch
            if line[:1] in "+-" and line[:3] not in ("+++", "---")
        ]
    return changes


# (folder, address, finding, unsafe code, removed and added lines)
REPAIRS = [
    (
        "public",
        "aws_db_instance.db",
        "RDS_PUBLICLY_ACCESSIBLE",
        _db("publicly_accessible     = true"),
        ["-publicly_accessible     = true", "+publicly_accessible     = false"],
    ),
    (
        "backups",
        "aws_db_instance.db",
        "RDS_NO_BACKUPS",
        _db("backup_retention_period = 0"),
        ["-backup_retention_period = 0", "+backup_retention_period = 7"],
    ),
    (
        "protection",
        "aws_db_instance.db",
        "RDS_NO_DELETION_PROTECTION",
        _db("deletion_protection     = false"),
        ["-deletion_protection     = false", "+deletion_protection     = true"],
    ),
    (
        "rotation",
        "aws_kms_key.k",
        "KMS_ROTATION_DISABLED",
        _key(""),
        ["+enable_key_rotation = true"],
    ),
    (
        "bucket",
        "aws_s3_bucket.b",
        "S3_DEFAULT_ENCRYPTION_MISSING",
        BUCKET,
        [
            '+resource "aws_s3_bucket_server_side_encryption_configuration" "b" {',
            "+bucket = aws_s3_bucket.b.id",
            "+rule {",
            "+apply_server_side_encryption_by_default {",
            '+sse_algorithm = "AES256"',
            "+}",
            "+}",
            "+}",
        ],
    ),
    (
        "trail",
        "aws_cloudtrail.t",
        "CLOUDTRAIL_NOT_LOGGING",
        _trail("enable_logging = false"),
        ["-enable_logging = false", "+enable_logging = true"],
    ),
    (
        "port",
        "aws_security_group.web",
        "PORT_OPEN_TO_INTERNET",
        _port("0.0.0.0/0"),
        ['-cidr_blocks = ["0.0.0.0/0"]', '+cidr_blocks = ["10.1.0.0/16"]'],
    ),
]


def test_17_01_seven_repairs_each_pass(csx, monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("CSX_REPO_PRIVATE", "true")
    changed, said = {}, {}
    for name, address, kind, code, _ in REPAIRS:
        code_dir = _folder(tmp_path, name, code)
        findings = _findings(tmp_path, (address, kind))
        out_dir = tmp_path / f"out-{name}"
        args = ["--findings", findings, "--code", code_dir, "--dry-run", "--out", out_dir]
        if name == "port":
            args += ["--allowed-range", "10.1.0.0/16"]
        exit_code, out = csx("fix-findings", *args)
        said[name] = (exit_code, "Pull requests opened: 1" in out)
        changed[name] = next(iter(_changes(out_dir).values())) if out_dir.exists() else out
    assert said == {r[0]: (0, True) for r in REPAIRS}
    assert changed == {r[0]: r[4] for r in REPAIRS}


def test_17_02_only_the_named_resource_changes(csx, monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("CSX_REPO_PRIVATE", "true")
    text = (
        "# publicly_accessible = true\n"
        'resource "aws_db_instance" "first" {\n'
        '  engine              = "postgres"\n'
        "  storage_encrypted   = true\n"
        "  publicly_accessible = false\n"
        "  deletion_protection = false\n"
        "}\n"
        'resource "aws_db_instance" "second" {\n'
        '  engine            = "postgres"\n'
        "  storage_encrypted = true\n"
        '  identifier        = "deletion_protection = false" # deletion_protection = false\n'
        "}\n"
    )
    code_dir = _folder(tmp_path, "infra", text)
    findings = _findings(tmp_path, ("aws_db_instance.second", "RDS_NO_DELETION_PROTECTION"))
    out_dir = tmp_path / "out"
    code, out = csx(
        "fix-findings", "--findings", findings, "--code", code_dir, "--dry-run", "--out", out_dir
    )
    assert code == 0 and "Pull requests opened: 1" in out
    patch = next(out_dir.iterdir()) / "patch.diff"
    lines = patch.read_text(encoding="utf-8").splitlines()
    changed = [x for x in lines if x[:1] in "+-" and x[:3] not in ("+++", "---")]
    assert changed == ["+  deletion_protection = true"]
    # The new line is the last one of the second database.
    assert lines[lines.index(changed[0]) - 1].strip().startswith("identifier")

    # The old one-attribute command does not guess between two resources.
    file = code_dir / "main.tf"
    args = ["plan-fix", "--resource-type", "aws_db_instance", "--attribute", "publicly_accessible"]
    code, out = csx(*args, "--file", file)
    assert code == 0 and json.loads(out)["mode"] == "plan_only"
    code, out = csx(*args, "--file", file, "--name", "second")
    written = json.loads(out)["updated_text"].split('resource "aws_db_instance" "second"')
    assert "publicly_accessible = false\n  deletion_protection = false" in written[0]
    assert written[1].rstrip().endswith("publicly_accessible = false\n}")


def test_17_06_these_get_a_plan_and_never_a_pull_request(csx, monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("CSX_REPO_PRIVATE", "true")
    text = (
        'variable "open" {\n  default = true\n}\n'
        'resource "aws_db_instance" "var" {\n'
        '  engine              = "postgres"\n'
        "  storage_encrypted   = false\n"
        "  publicly_accessible = var.open\n"
        "}\n"
        'resource "aws_db_instance" "many" {\n'
        "  count               = 2\n"
        '  engine              = "postgres"\n'
        "  deletion_protection = false\n"
        "}\n"
        'resource "aws_ebs_volume" "disk" {\n  availability_zone = "us-east-1a"\n  size = 8\n}\n'
    )
    code_dir = _folder(tmp_path, "infra", text)
    findings = _findings(
        tmp_path,
        ("aws_db_instance.var", "RDS_PUBLICLY_ACCESSIBLE"),
        ("aws_db_instance.many", "RDS_NO_DELETION_PROTECTION"),
        ("module.net.aws_db_instance.inner", "RDS_NO_BACKUPS"),
        ("aws_db_instance.var", "RDS_STORAGE_UNENCRYPTED"),
        ("aws_ebs_volume.disk", "EBS_VOLUME_UNENCRYPTED"),
        ("aws_vpc.main", "VPC_FLOW_LOGS_MISSING"),
        ("aws_iam_policy.all", "IAM_FULL_ADMIN"),
    )
    out_dir = tmp_path / "out"
    code, out = csx(
        "fix-findings",
        "--findings",
        findings,
        "--code",
        code_dir,
        "--dry-run",
        "--limit",
        "10",
        "--out",
        out_dir,
    )
    assert code == 0 and "Pull requests opened: 0" in out
    plans = [x for x in out.splitlines() if x.startswith("Plan for a person (no pull request)")]
    assert len(plans) == 7 and not out_dir.exists()
    for why in (
        "comes from a variable",
        "uses count or for_each",
        "inside a module",
        "encrypting an existing database replaces it",
        "encrypting an existing disk replaces it",
        "flow logs need a role",
        "an access rule needs a person",
    ):
        assert why in out


def _fake_github(tmp_path: Path, monkeypatch: Any, files: dict[str, str]) -> Path:
    """A real git repository with a bare remote, and a fake ``gh`` that remembers requests."""
    for name in ("GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL", "EMAIL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(tmp_path / "no-git-config"))
    monkeypatch.setenv("CSX_TEST_PRS", str(tmp_path / "prs.json"))
    monkeypatch.setenv("CSX_REPO_PRIVATE", "true")

    def git(*args: str, cwd: Path) -> None:
        subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)

    repo = tmp_path / "repo"
    for name, text in files.items():
        _folder(repo, name, text)
    git("init", "-q", "-b", "main", cwd=repo)
    git("add", ".", cwd=repo)
    git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "x", cwd=repo)
    git("init", "-q", "--bare", str(tmp_path / "remote.git"), cwd=tmp_path)
    git("remote", "add", "origin", str(tmp_path / "remote.git"), cwd=repo)
    git("push", "-q", "origin", "main", cwd=repo)

    tools = tmp_path / "tools"
    tools.mkdir()
    script = tools / "gh.py"
    script.write_text(
        "import json, os, pathlib, sys\n"
        "store = pathlib.Path(os.environ['CSX_TEST_PRS'])\n"
        "prs = json.loads(store.read_text()) if store.exists() else []\n"
        "args = sys.argv[1:]\n"
        "if args[:2] == ['pr', 'list']:\n"
        "    print(json.dumps(prs))\n"
        "elif args[:2] == ['pr', 'create']:\n"
        "    value = lambda flag: args[args.index(flag) + 1]\n"
        "    prs.append({'headRefName': value('--head'), 'isCrossRepository': False,\n"
        "                'title': value('--title'),\n"
        "                'body': pathlib.Path(value('--body-file')).read_text('utf-8')})\n"
        "    store.write_text(json.dumps(prs))\n"
        "    print(f'https://github.test/pull/{len(prs)}')\n",
        encoding="utf-8",
    )
    if sys.platform == "win32":
        launcher = tools / "gh.bat"
        launcher.write_text(f'@"{sys.executable}" "{script}" %*\n', encoding="utf-8")
    else:
        launcher = tools / "gh"
        launcher.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n')
        launcher.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tools}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.chdir(repo)
    return repo


def _opened(tmp_path: Path) -> list[dict[str, str]]:
    store = tmp_path / "prs.json"
    return json.loads(store.read_text(encoding="utf-8")) if store.exists() else []


def test_17_07_the_pull_request_names_the_risk(csx, monkeypatch, tmp_path: Path) -> None:
    repo = _fake_github(
        tmp_path,
        monkeypatch,
        {
            "db": _db("publicly_accessible = true"),
            "backups": _db("backup_retention_period = 0"),
        },
    )
    for folder, kind in (("db", "RDS_PUBLICLY_ACCESSIBLE"), ("backups", "RDS_NO_BACKUPS")):
        findings = _findings(tmp_path, ("aws_db_instance.db", kind))
        args = ["--findings", findings, "--code", repo / folder, "--repo-root", repo]
        if folder == "backups":
            # The branch name is made from the address: the first request is closed by now.
            (tmp_path / "first.json").write_text((tmp_path / "prs.json").read_text("utf-8"))
            (tmp_path / "prs.json").unlink()
        code, out = csx("fix-findings", *args)
        assert code == 0 and "PR: https://github.test/pull/1" in out
        body = _opened(tmp_path)[0]["body"]
        assert "## Risk before you merge" in body and "Check result: **PASS**" in body
        if folder == "db":
            assert "lose access" in body and "-  publicly_accessible = true" in body
            assert "publicly_accessible = false" in body
        else:
            assert "restart the database" in body and "backup_retention_period = 7" in body


def test_17_08_a_second_run_changes_nothing_and_a_new_fix_ends_approval(
    csx, monkeypatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("CSX_REPO_PRIVATE", "true")
    code_dir = _folder(tmp_path, "infra", _port("0.0.0.0/0"))
    address, kind = "aws_security_group.web", "PORT_OPEN_TO_INTERNET"
    findings = _findings(tmp_path, (address, kind))
    data = tmp_path / "data"
    _track(data, kind, address)

    def fix(allowed: str) -> str:
        args = ["--findings", findings, "--code", code_dir, "--dry-run", "--data", data]
        code, out = csx("fix-findings", *args, "--allowed-range", allowed)
        assert code == 0 and "Pull requests opened: 1" in out
        return csx("findings", "--data", data)[1]

    first = fix("10.1.0.0/16")
    finding = first.split("  - ")[1].split()[0]
    assert "in_repair" in first and "not approved" in first
    code, approved = csx("findings", "--data", data, "--approve-fix", finding, "--by", "ann")
    assert code == 0 and "approved by ann" in approved
    before = (data / "finding-states.json").read_bytes()
    assert fix("10.1.0.0/16") == approved  # the same fix again: nothing changes
    assert (data / "finding-states.json").read_bytes() == before
    newer = fix("10.2.0.0/16")
    assert "not approved" in newer and "approved by ann" not in newer
    assert newer.split("(fix ")[1][:12] != approved.split("(fix ")[1][:12]


def _snapshot(path: Path, at: str, found: bool, read: str = "complete") -> Path:
    """A snapshot file with one public database, or none, written by hand."""
    finding = {
        "resource_key": "aws:abc:us-east-1:rds:db_instance:db",
        "rule": "RDS_PUBLICLY_ACCESSIBLE",
        "cause": "publicly_accessible=true",
        "severity": "High",
        "required_reads": ["rds:db_instances"],
    }
    doc = {
        "schema": "cloudspartanx-snapshot-1",
        "account_hash": "abc",
        "region": "us-east-1",
        "captured_at": at,
        "coverage": {"rds:db_instances": read},
        "findings": [finding] if found else [],
    }
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _track(data: Path, kind: str, address: str) -> None:
    """One open finding with its Terraform address, as a scan with --data leaves it."""
    from cloudspartanx.finding_states import Store

    store = Store(data)
    store.apply_scan(
        {
            "account_hash": "abc",
            "region": "us-east-1",
            "captured_at": "2026-01-01T00:00:00+00:00",
            "coverage": {},
            "findings": [
                {
                    "resource_key": "aws:abc:us-east-1:ec2:security_group:sg-1",
                    "rule": kind,
                    "cause": "0.0.0.0/0",
                    "severity": "High",
                    "required_reads": ["ec2:security_group_rules"],
                }
            ],
        },
        {(kind, "sg-1"): address},
    )
    store.save()


def test_17_09_acknowledged_and_in_repair_are_states(csx, monkeypatch, tmp_path: Path) -> None:
    data = tmp_path / "data"
    first = _snapshot(tmp_path / "1.json", "2026-01-01T00:00:00+00:00", True)
    code, out = csx("findings", "--data", data, "--snapshot", first)
    assert code == 0 and "Findings (1):" in out and out.strip().endswith(": open")
    finding = out.split("  - ")[1].split()[0]
    code, out = csx("findings", "--data", data, "--acknowledge", finding)
    assert "Findings (1):" in out and out.strip().endswith(": acknowledged")  # nothing is hidden

    # in_repair needs a fix: there is nothing to approve or refuse without one.
    code, out = csx("findings", "--data", data, "--refuse-fix", finding)
    assert code == 3 and "no fix in work" in out

    from cloudspartanx import clock
    from cloudspartanx.finding_states import Store

    def register() -> str:
        store = Store(data)
        item = next(iter(store.findings.values()))
        item["address"] = "aws_db_instance.db"
        assert store.register_fix("RDS_PUBLICLY_ACCESSIBLE", "aws_db_instance.db", "abc123")
        store.save()
        return csx("findings", "--data", data)[1]

    assert "in_repair (fix abc123, not approved)" in register()
    code, out = csx("findings", "--data", data, "--refuse-fix", finding)
    assert code == 0 and out.strip().endswith(": open")
    register()
    later = clock.utc_now()
    monkeypatch.setattr(clock, "utc_now", lambda: later.replace(year=later.year + 1))
    code, out = csx("findings", "--data", data)
    assert code == 0 and out.strip().endswith(": open")


def test_17_10_only_a_complete_later_scan_makes_it_fixed(csx, tmp_path: Path) -> None:
    data = tmp_path / "data"

    def take(name: str, at: str, found: bool, read: str = "complete") -> str:
        path = _snapshot(tmp_path / name, at, found, read)
        code, out = csx("findings", "--data", data, "--snapshot", path)
        assert code == 0
        return out.strip().rsplit(": ", 1)[1]

    assert take("1", "2026-01-02T00:00:00+00:00", True) == "open"
    assert take("2", "2026-01-03T00:00:00+00:00", False, "failed") == "open"
    assert take("3", "2026-01-01T00:00:00+00:00", False) == "open"  # an older scan
    assert take("4", "2026-01-04T00:00:00+00:00", False, "partial") == "open"
    assert take("5", "2026-01-05T00:00:00+00:00", False) == "fixed"
    assert take("6", "2026-01-06T00:00:00+00:00", True) == "reopened"


def test_17_11_from_scan_to_fixed(csx, monkeypatch, tmp_path: Path) -> None:
    repo = _fake_github(tmp_path, monkeypatch, {"infra": _db("publicly_accessible = true")})
    code_dir, data = repo / "infra", tmp_path / "data"
    found = tmp_path / "scan.json"
    scan = ["scan", "--fake", "--code", code_dir, "--data", data, "--findings-out", found]
    code, out = csx(*scan)
    assert code in (0, 2), out
    listed = csx("findings", "--data", data)[1]
    line = next(x for x in listed.splitlines() if "RDS_PUBLICLY_ACCESSIBLE" in x)
    assert "aws_db_instance.db: open" in line

    args = ["--findings", found, "--code", code_dir, "--repo-root", repo, "--data", data]
    code, out = csx("fix-findings", *args)
    assert code == 0 and "PR: https://github.test/pull/1" in out
    assert _opened(tmp_path)[0]["title"] == "Fix RDS_PUBLICLY_ACCESSIBLE on aws_db_instance.db"
    listed = csx("findings", "--data", data)[1]
    line = next(x for x in listed.splitlines() if "RDS_PUBLICLY_ACCESSIBLE" in x)
    assert "in_repair" in line

    # A person merges and applies it: the code is now what the pull request wrote.
    text = (code_dir / "main.tf").read_text(encoding="utf-8")
    (code_dir / "main.tf").write_text(
        text.replace("publicly_accessible = true", "publicly_accessible = false"), "utf-8"
    )
    code, out = csx(*scan)
    listed = csx("findings", "--data", data)[1]
    line = next(x for x in listed.splitlines() if "RDS_PUBLICLY_ACCESSIBLE" in x)
    assert line.endswith("aws_db_instance.db: fixed")
