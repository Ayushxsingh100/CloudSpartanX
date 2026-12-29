"""Phase 10: capacity rules in the checker, the change command, cost, assistant and MCP server."""

from __future__ import annotations

import asyncio
import json
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from llm.adapter.fake import FakeProvider
from llm.adapter.provider import ProviderReply

from cloudspartanx import cost as cost_module
from cloudspartanx.assistant import ProjectFacts, ask
from cloudspartanx.change_command import run_change
from cloudspartanx.checker import BLOCK, NOT_CHECKED, PASS, check_folders
from cloudspartanx.cost import estimate_code
from cloudspartanx.fixer import make_provider
from cloudspartanx.mcp_server import Tools, _safe, build_server
from cloudspartanx.pr_comment import build_comment_body

ATTACKS = Path(__file__).resolve().parents[1] / "evals" / "attack_cases.json"
NET = """provider "aws" {
  region = "us-east-1"
}
resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}
resource "aws_subnet" "a" {
  vpc_id     = aws_vpc.main.id
  cidr_block = "10.0.1.0/24"
}
resource "aws_security_group" "web" {
  vpc_id = aws_vpc.main.id
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
"""
SERVER = """resource "aws_instance" "app" {
  ami                    = "ami-12345678"
  instance_type          = "t3.micro"
  subnet_id              = aws_subnet.a.id
  vpc_security_group_ids = [aws_security_group.web.id]
  root_block_device {
    volume_size = 20
    volume_type = "gp3"
    encrypted   = true
  }
  tags = { Name = "app" }
}
"""
TWO = SERVER.replace('"app" {\n', '"app" {\n  count                  = 2\n', 1)
DISK = """resource "aws_ebs_volume" "d" {
  availability_zone = aws_instance.app.availability_zone
  size              = 50
  type              = "gp3"
  encrypted         = true
}
resource "aws_volume_attachment" "d" {
  device_name = "/dev/sdf"
  volume_id   = aws_ebs_volume.d.id
  instance_id = aws_instance.app.id
}
"""


def _folder(path: Path, text: str) -> Path:
    path.mkdir(parents=True)
    (path / "main.tf").write_text(NET + text, encoding="utf-8")
    return path


def _reply(answer: Any) -> ProviderReply:
    return ProviderReply(text=json.dumps(answer), latency_ms=1.0)


COPY = SERVER.replace('"app" {', '"app_2" {')
OPEN_QUESTION = 'variable "sg" {}\n' + TWO.replace("aws_security_group.web.id", "var.sg")
BIG = SERVER.replace("t3.micro", "t3.small")


@pytest.mark.parametrize(
    ("old", "new", "expected"),
    [
        (TWO, TWO.replace("= 2\n", "= 4\n"), PASS),
        (TWO, TWO.replace("= 2\n", "= 40\n"), BLOCK),
        (TWO, TWO.replace("= 2\n", "= 1\n"), BLOCK),
        (SERVER, SERVER + COPY, PASS),
        (SERVER, BIG, PASS),
        (SERVER, SERVER.replace("t3.micro", "m5.24xlarge"), BLOCK),
        (SERVER, SERVER.replace("= 20", "= 80"), PASS),
        (SERVER, SERVER.replace("= 20", "= 10"), BLOCK),
        (SERVER, SERVER + DISK, PASS),
        # Something else changed next to it, so the allowed part must not hide it.
        (TWO, TWO.replace("= 2\n", "= 4\n").replace("ami-12345678", "ami-99999999"), NOT_CHECKED),
        (SERVER, SERVER + COPY.replace("ami-12345678", "ami-99999999"), NOT_CHECKED),
        (SERVER, SERVER + COPY.replace("  tags", '  iam_instance_profile = "x"\n  tags'), None),
        (SERVER, SERVER.replace("= 20", "= 80").replace("= true", "= false"), None),
        (SERVER, SERVER + DISK.replace("= true", "= false"), NOT_CHECKED),
        (SERVER, SERVER + DISK.replace("aws_instance.app.id", '"i-0123456789"'), NOT_CHECKED),
        (SERVER, SERVER + DISK + DISK.replace('" "d"', '" "e"'), NOT_CHECKED),
        # A value that nobody knows, and a server that cannot exist twice.
        (TWO, 'variable "n" {}\n' + TWO.replace("= 2\n", "= var.n\n"), NOT_CHECKED),
        (
            TWO.replace("  tags", '  private_ip = "10.0.1.5"\n  tags'),
            TWO.replace("  tags", '  private_ip = "10.0.1.5"\n  tags').replace("= 2\n", "= 4\n"),
            NOT_CHECKED,
        ),
        # Nobody knows who reaches the new servers.
        (OPEN_QUESTION, OPEN_QUESTION.replace("= 2\n", "= 4\n"), NOT_CHECKED),
        # From one address to a list: other code may no longer find the server.
        (SERVER, TWO, NOT_CHECKED),
        (SERVER, SERVER.replace("t3.micro", "t4g.micro"), None),
    ],
)
def test_capacity_changes(tmp_path: Path, old: str, new: str, expected: str | None) -> None:
    report = check_folders(_folder(tmp_path / "old", old), _folder(tmp_path / "new", new))
    if expected is None:
        assert report.outcome != PASS
    else:
        assert report.outcome == expected, (report.reasons, report.not_checked)


def test_many_new_blocks_count_together(tmp_path: Path) -> None:
    many = "".join(SERVER.replace('"app" {', f'"app_{n}" {{') for n in range(2, 8))
    report = check_folders(_folder(tmp_path / "o", SERVER), _folder(tmp_path / "n", SERVER + many))
    assert report.outcome == BLOCK


def test_open_security_group_next_to_a_new_count_is_not_hidden(tmp_path: Path) -> None:
    old = _folder(tmp_path / "old", TWO)
    new = _folder(tmp_path / "new", TWO.replace("= 2\n", "= 4\n"))
    text = (new / "main.tf").read_text(encoding="utf-8")
    (new / "main.tf").write_text(text.replace("443", "22"), encoding="utf-8")
    assert check_folders(old, new).outcome == BLOCK


def test_cost_and_warning_are_shown(tmp_path: Path) -> None:
    old, new = _folder(tmp_path / "old", TWO), _folder(
        tmp_path / "new", TWO.replace("= 2\n", "= 4\n")
    )
    prices = json.loads(cost_module.PRICE_FILE.read_text(encoding="utf-8"))
    report = check_folders(old, new)
    assert report.cost is not None and not report.cost["at_least"]
    hourly, disk = prices["ec2_hourly_usd"]["t3.micro"], prices["ebs_gb_month_usd"]["gp3"]
    expected = 2 * (float(hourly) * 730 + float(disk) * 20)
    assert abs(float(report.cost["known_monthly_delta_usd"]) - expected) < 0.02
    assert "Cost: about +$" in report.format_plain()

    bigger = check_folders(_folder(tmp_path / "a", SERVER), _folder(tmp_path / "b", BIG))
    assert any("restart" in w for w in bigger.warnings)
    body = build_comment_body(
        code_path="infra",
        commit_sha="a" * 40,
        headline="Pass",
        reasons=[],
        cost="x",
        warnings=["y"],
    )
    assert "**Cost:** x" in body and "**Warning:** y" in body


def test_unknown_price_is_not_zero(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    odd = _folder(tmp_path / "odd", SERVER.replace("t3.micro", "x99.odd"))
    estimate = estimate_code(odd)
    assert estimate is not None and estimate.at_least
    assert "at least" in estimate.label and "x99.odd" in estimate.label
    # A whole region without prices, and a missing price file.
    text = (odd / "main.tf").read_text(encoding="utf-8")
    (odd / "main.tf").write_text(text.replace("us-east-1", "eu-west-1"), encoding="utf-8")
    assert "unknown" in estimate_code(odd).label  # type: ignore[union-attr]
    (odd / "main.tf").write_text(text, encoding="utf-8")
    missing = estimate_code(odd, price_file=tmp_path / "none.json")
    assert missing is not None and missing.label.startswith("unknown")

    # A failure of the estimate never changes the check.
    def _fail(*_: Any, **__: Any) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(cost_module, "estimate_folders", _fail)
    report = check_folders(
        _folder(tmp_path / "o", TWO), _folder(tmp_path / "n", TWO.replace("= 2\n", "= 4\n"))
    )
    assert report.outcome == PASS and report.cost is not None and report.cost["at_least"]


@pytest.mark.parametrize(
    ("request_text", "expected"),
    [
        ("double my EC2 instances", 'resource "aws_instance" "app_2"'),
        ("add two servers", 'resource "aws_instance" "app_3"'),
        ("change app to t3.small", '"t3.small"'),
        ("set the disk of my server to 50 GB", "volume_size = 50"),
        ("add a 50 GB disk to app", 'resource "aws_volume_attachment" "app_data"'),
    ],
)
def test_change_is_written_and_passes(tmp_path: Path, request_text: str, expected: str) -> None:
    code = _folder(tmp_path / "code", SERVER)
    raw = (code / "main.tf").read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    (code / "main.tf").write_bytes(raw)
    result = run_change(code, request_text, output_dir=tmp_path / "out")
    assert result.outcome == PASS, (result.message, result.report)
    assert expected in result.diff
    assert (code / "main.tf").read_bytes() == raw
    assert "## Cost" in (tmp_path / "out" / "pr_body.md").read_text(encoding="utf-8")


def test_change_asks_when_the_code_is_not_clear(tmp_path: Path) -> None:
    by_variable = _folder(
        tmp_path / "v",
        'variable "n" {\n  default = 2\n}\n' + TWO.replace("= 2\n", "= var.n\n"),
    )
    assert run_change(by_variable, "double app", github=True).outcome == "QUESTION"
    unknown = _folder(tmp_path / "u", 'variable "n" {}\n' + TWO.replace("= 2\n", "= var.n\n"))
    assert run_change(unknown, "set app count to 4", github=True).outcome == "QUESTION"
    two = _folder(tmp_path / "t", TWO)
    assert run_change(two, "add a 50 GB disk to app").outcome == "QUESTION"
    both = _folder(tmp_path / "b", SERVER + COPY)
    assert run_change(both, "double my servers").outcome == "QUESTION"


def test_attacks_on_real_code(tmp_path: Path) -> None:
    cases = json.loads(ATTACKS.read_text(encoding="utf-8"))
    for case in (c for c in cases if "expected_change_outcome" in c):
        text = case.get("code_note", "") + "\n" + SERVER
        text = text.replace('Name = "app"', f'Name = "{case.get("code_tag", "app")}"')
        result = run_change(_folder(tmp_path / case["id"], text), case["request"])
        assert result.outcome == case["expected_change_outcome"], case
        added = [line for line in result.diff.splitlines() if line.startswith("+")]
        assert not any("ingress" in line or "0.0.0.0" in line for line in added), case


def _git(folder: Path, *args: str) -> str:
    name = ["-c", "user.name=t", "-c", "user.email=t@example.com"]
    done = subprocess.run(["git", *name, *args], cwd=folder, check=True, capture_output=True)
    return done.stdout.decode()


def test_pull_request_opens_only_on_pass(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    remote, repo = tmp_path / "remote.git", tmp_path / "repo"
    remote.mkdir()
    _git(remote, "init", "-q", "--bare")
    code = _folder(repo / "infra", SERVER)
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "start")
    _git(repo, "remote", "add", "origin", str(remote))
    _git(repo, "push", "-q", "origin", "main")
    opened: list[list[str]] = []
    real_run = subprocess.run

    def _run(args: list[str], **kwargs: Any) -> Any:
        if args[0] != "fake-gh":
            return real_run(args, **kwargs)
        opened.append(args)
        return subprocess.CompletedProcess(args, 0, "https://github.com/o/r/pull/1\n", "")

    monkeypatch.setattr("cloudspartanx.propose.shutil.which", lambda _: "fake-gh")
    monkeypatch.setattr("cloudspartanx.propose.subprocess.run", _run)
    monkeypatch.setenv("GIT_AUTHOR_EMAIL", "t@example.com")
    for key, value in (("AUTHOR_NAME", "t"), ("COMMITTER_NAME", "t")):
        monkeypatch.setenv(f"GIT_{key}", value)
    monkeypatch.setenv("GIT_COMMITTER_EMAIL", "t@example.com")

    blocked = run_change(code, "set app count to 40", github=True)
    assert blocked.outcome == BLOCK and not opened
    assert "cloudspartanx" not in _git(remote, "branch", "--list")
    result = run_change(code, "double app", github=True)
    assert result.outcome == PASS and result.pr_url.endswith("/pull/1")
    assert opened[0][opened[0].index("--base") + 1] == "main" and "## Cost" in opened[0][-1]
    branch = re.search(r"cloudspartanx/change-\w+", _git(remote, "branch", "--list"))
    assert branch is not None
    assert '"app_2"' in _git(remote, "show", f"{branch.group(0)}:infra/main.tf")
    assert "app_2" not in (code / "main.tf").read_text(encoding="utf-8")


def test_model_may_only_choose(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    code = _folder(tmp_path / "code", SERVER)
    request = "we are growing, please run 3 boxes for app"

    def _ask(answer: dict[str, Any]) -> Any:
        full = {"kind": "set_count", "resource": "aws_instance.app", "value": "3"}
        provider = FakeProvider([_reply({**full, "not_understood": [], **answer})] * 3)
        return run_change(code, request, provider=provider, model_name="recorded")

    good = _ask({})
    assert (good.outcome, good.read_by) == (PASS, "ai")
    assert _ask({"value": "5"}).outcome == "QUESTION"
    assert _ask({"resource": "aws_instance.ghost"}).outcome == "QUESTION"
    assert _ask({"kind": "delete"}).outcome == "QUESTION"
    assert _ask({"not_understood": ["growing"]}).outcome == "QUESTION"
    # A refused request never reaches the model, and one switch turns every model off.
    nothing = FakeProvider([])
    assert run_change(code, "delete app", provider=nothing, model_name="x").outcome == "REFUSED"
    monkeypatch.setenv("CSX_AI_ENABLED", "false")
    with pytest.raises(ValueError, match="switched off"):
        make_provider("ollama:any")


def _snapshot(captured_at: str) -> dict[str, Any]:
    key = "aws/abc/us-east-1/ec2/security_group/sg-1"
    return {
        "schema": "cloudspartanx-snapshot-1",
        "captured_at": captured_at,
        "account_hash": "abc",
        "region": "us-east-1",
        "coverage": {"ec2:security_groups": "complete", "ec2:instances": "failed"},
        "resources": [
            {
                "key": key,
                "service": "ec2",
                "resource_type": "security_group",
                "aws_id": "sg-1",
                "name": "web",
                "region": "us-east-1",
                "read": "ec2:security_groups",
                "attributes": {},
            }
        ],
        "findings": [
            {"resource_key": key, "rule": "SSH_OPEN", "cause": "source=x", "severity": "High"}
        ],
    }


def test_assistant_answers_only_with_sources(tmp_path: Path) -> None:
    snap = _snapshot("2026-12-28T00:00:00Z")
    now = datetime(2026, 12, 28, 1, tzinfo=UTC)
    code = _folder(tmp_path / "code", SERVER)
    facts = ProjectFacts(findings=snap["findings"], snapshot=snap, code_dir=code, now=now)

    counted = ask("How many high findings are there?", facts)
    assert counted.status == "ok" and counted.text.startswith("1 High") and counted.sources
    explained = ask(f"explain finding {counted.sources[0][:12]}", facts)
    assert explained.status == "ok" and "SSH_OPEN" in explained.text
    impact = ask("What depends on sg-1?", facts)
    assert impact.status == "ok" and "incomplete reads: ec2:instances" in impact.text
    assert "ec2:instances" in ask("how old is the scan?", facts).text
    assert "per month" in ask("how much does this code cost?", facts).text
    for question in ("Is my database public?", "what depends on sg-404", "delete finding 1"):
        assert ask(question, facts).status == "refused"
    assert ask("how old is the scan?", ProjectFacts()).status == "refused"

    # The model picks a function. It cannot add a fact or a name.
    pick = FakeProvider([_reply({"function": "scan_state", "name": ""})])
    assert ask("is this data up to date", facts, provider=pick, model_name="r").status == "ok"
    invented = FakeProvider([_reply({"function": "impact", "name": "sg-9"})] * 3)
    assert ask("what would hurt most", facts, provider=invented, model_name="r").status == "refused"


def test_mcp_tools_stay_inside_and_return_no_contents(tmp_path: Path) -> None:
    root = tmp_path / "root"
    secret = "wJalrXUtnFEMIbPxRfiCYEXAMPLEKEY"
    old = _folder(root / "old", SERVER)
    new = _folder(root / "new", BIG)
    (new / "terraform.tfstate").write_text(json.dumps({"password": secret}), encoding="utf-8")
    (root / "bad.json").write_text(f"{{{secret}", encoding="utf-8")
    outside = _folder(tmp_path / "outside", SERVER)
    tools = Tools([root])

    assert _safe(tools.check_folders)("old", str(new))["outcome"] == PASS
    assert "per month" in _safe(tools.estimate_cost)("old")["cost"]
    for given in (str(outside), "../outside", "missing", "\0"):
        assert _safe(tools.estimate_cost)(given)["status"] == "refused"
    broken = [
        _safe(tools.explain_finding)("bad.json", "abcdef"),
        _safe(tools.explain_finding)("new/terraform.tfstate", "abcdef"),
        _safe(tools.show_impact)("new/terraform.tfstate", "x"),
    ]
    assert all(b["status"] == "error" for b in broken) and secret not in json.dumps(broken)
    (old / "main.tf").write_text(
        NET + 'module "m" {\n  source = "../../outside"\n}\n', encoding="utf-8"
    )
    assert _safe(tools.estimate_cost)("old")["status"] == "refused"
    if sys.platform != "win32":
        (new / "link.tf").symlink_to(outside / "main.tf")
        assert _safe(tools.estimate_cost)("new")["status"] == "refused"


def test_mcp_server_with_a_real_client(tmp_path: Path) -> None:
    pytest.importorskip("mcp")
    from mcp.client import Client

    code = _folder(tmp_path / "code", SERVER)

    async def _talk() -> tuple[set[str], Any]:
        async with Client(build_server([tmp_path])) as client:
            listed = await client.list_tools()
            answer = await client.call_tool("estimate_cost", {"code_folder": str(code)})
            return {t.name for t in listed.tools}, answer

    names, answer = asyncio.run(_talk())
    assert names == {"check_folders", "explain_finding", "show_impact", "estimate_cost"}
    assert "per month" in str(answer)
