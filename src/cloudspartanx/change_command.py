"""``cloudspartanx change``: a wish in plain words becomes a checked Terraform change (Phase 10C).

The program writes the change into a copy of the code, not an AI model. It never touches AWS. A pull
request opens only with ``github=True`` and only when the check says Pass.
"""

from __future__ import annotations

import re
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from core.terraform_model.config import ParseStatus, load_configuration
from core.terraform_model.hcl.ast import Attribute, Block, Literal
from core.terraform_model.normalization import normalize_directory

from cloudspartanx.capacity import (
    BLOCK,
    PASS,
    limits_from_env,
    nested_blocks,
    root_size,
    value_of,
)
from cloudspartanx.change_agent import ChangePlan, plan_change_request
from cloudspartanx.checker import _NOW, CheckReport, check_folders
from cloudspartanx.expand import expand_folder
from cloudspartanx.propose import _unified_diff, propose_fix
from cloudspartanx.source_copy import copy_source, source_dirs
from cloudspartanx.writeback import common_source_root


@dataclass
class ChangeResult:
    outcome: str  # PASS | BLOCK | NOT_CHECKED | QUESTION | REFUSED
    message: str
    plan: ChangePlan | None = None
    read_by: str = "program"
    report: CheckReport | None = None
    diff: str = ""
    impact: dict[str, Any] | None = None
    pr_url: str = ""
    notes: list[str] = field(default_factory=list)

    @property
    def exit_code(self) -> int:
        return {PASS: 0, BLOCK: 1}.get(self.outcome, 2)


class _Question(Exception):
    """The code does not allow a sure change, so a person has to decide."""


@dataclass(frozen=True)
class _Server:
    path: Path
    block: Block

    def attribute(self, name: str) -> Attribute | None:
        return _attribute(self.block, name)


def _attribute(block: Block, name: str) -> Attribute | None:
    for item in block.body.items:
        if isinstance(item, Attribute) and item.name == name:
            return item
    return None


def _address(block: Block) -> str:
    return ".".join(label.value for label in block.labels)


def _blocks(folder: Path) -> dict[str, _Server]:
    """All resource blocks written in this folder itself, not in modules."""
    outcome = load_configuration(folder)
    if outcome.status != ParseStatus.OK or outcome.configuration is None:
        raise ValueError("the Terraform code cannot be read")
    return {
        _address(item): _Server(folder / name, item)
        for name, body in outcome.configuration.bodies.items()
        for item in body.items
        if isinstance(item, Block) and item.type == "resource" and len(item.labels) == 2
    }


def read_servers(code_dir: Path) -> dict[str, dict[str, object]]:
    """The servers in the code with their number, type and root disk. Unknown values are None."""
    names = {a for a in _blocks(code_dir) if a.startswith("aws_instance.")}
    facts: dict[str, dict[str, object]] = {n: {"count": 0} for n in sorted(names)}
    with tempfile.TemporaryDirectory(prefix="cloudspartanx-servers-") as tmp:
        folder = expand_folder(code_dir, out_dir=Path(tmp) / "flat").effective_dir
        resources = normalize_directory(folder, now=_NOW).resources
    if resources is None:
        raise ValueError("the Terraform code cannot be read")
    unknown: set[str] = set()
    for res in resources:
        name = res.address.split("[", 1)[0]
        if name not in facts:
            continue
        if str(res.support_status.value) == "UNKNOWN":
            unknown.add(name)
            continue
        fact = facts[name]
        fact["count"] = int(fact["count"] or 0) + 1  # type: ignore[call-overload]
        fact.setdefault("instance_type", value_of(res.attributes.get("instance_type")))
        fact.setdefault("root_volume_size_gb", root_size(res.attributes))
    for name in unknown:
        facts[name]["count"] = None
    return facts


def _literal(attr: Attribute | None, what: str) -> Any:
    if attr is None:
        raise _Question(f"{what} is not written in the code, so I cannot change it safely.")
    if not isinstance(attr.expr, Literal):
        raise _Question(
            f"{what} comes from a variable or a calculation. Change that value yourself, "
            "then run 'cloudspartanx check'."
        )
    return attr.expr


def _replace(raw: bytes, literal: Any, text: str) -> bytes:
    return raw[: literal.range.start_byte] + text.encode() + raw[literal.range.end_byte :]


def _free_name(base: str, taken: set[str], *, first: bool = False) -> str:
    if first and base not in taken:
        return base
    number = 2
    while f"{base}_{number}" in taken:
        number += 1
    taken.add(f"{base}_{number}")
    return f"{base}_{number}"


def _new_disk(server: _Server, blocks: dict[str, _Server], size: int, folder: Path) -> str:
    """The text of one encrypted disk and its attachment."""
    address = _address(server.block)
    name = server.block.labels[1].value
    count = server.attribute("count")
    if server.attribute("for_each") is not None or (
        count is not None and getattr(count.expr, "value", None) != 1
    ):
        raise _Question(f"{address} can be several servers. A new disk belongs to exactly one.")
    target = address if count is None else f"{address}[0]"
    used: set[str] = set()
    known = True
    for res in normalize_directory(folder, now=_NOW).resources or ():
        if res.resource_type == "aws_volume_attachment":
            used.add(str(value_of(res.attributes.get("device_name"))))
        elif res.address.split("[", 1)[0] == address:
            for kind in ("ebs_block_device", "ephemeral_block_device"):
                more = nested_blocks(res.attributes, kind)
                known = known and more is not None
                used |= {str(value_of(b.get("device_name"))) for b in more or []}
    letters = {d[-1] for d in used}
    free = [x for x in "fghijklmnop" if x not in letters]
    if not known or "None" in used or not free:
        raise _Question("I cannot see which device names are free on this server.")
    taken = {a.split(".", 1)[1] for a in blocks}
    disk = _free_name(f"{name}_data", taken, first=True)
    return (
        f'resource "aws_ebs_volume" "{disk}" {{\n'
        f"  availability_zone = {target}.availability_zone\n"
        f"  size              = {size}\n"
        f'  type              = "gp3"\n'
        f"  encrypted         = true\n"
        f"}}\n\n"
        f'resource "aws_volume_attachment" "{disk}" {{\n'
        f'  device_name = "/dev/sd{free[0]}"\n'
        f"  volume_id   = aws_ebs_volume.{disk}.id\n"
        f"  instance_id = {target}.id\n"
        f"}}\n"
    )


def write_change(plan: ChangePlan, folder: Path) -> None:
    """Write one planned change into ``folder``, which must be a copy."""
    blocks = _blocks(folder)
    server = blocks[plan.resource]
    raw = server.path.read_bytes()
    end = server.block.range.end_byte
    new, kind = plan.new_value, plan.change_kind
    added = ""
    if server.path.is_symlink():
        raise _Question(f"{plan.resource} is in a linked file.")
    if kind == "instance_type":
        literal = _literal(server.attribute("instance_type"), f"The type of {plan.resource}")
        raw = _replace(raw, literal, f'"{new}"')
    elif kind == "root_volume_size_gb":
        roots = [
            b
            for b in server.block.body.items
            if isinstance(b, Block) and b.type == "root_block_device"
        ]
        size = _attribute(roots[0], "volume_size") if len(roots) == 1 else None
        raw = _replace(raw, _literal(size, f"The disk size of {plan.resource}"), str(new))
    elif kind == "new_disk_gb":
        added = _new_disk(server, blocks, int(new or 0), folder)
    elif server.attribute("for_each") is not None:
        raise _Question(f"{plan.resource} uses for_each. Add a name to its list yourself.")
    elif (count := server.attribute("count")) is not None:
        raw = _replace(raw, _literal(count, f"The count of {plan.resource}"), str(new))
    else:
        # A new count would change the address, and other code would no longer find the server.
        text = raw[server.block.range.start_byte : end].decode("utf-8")
        label = server.block.labels[1].value
        head = re.match(r'resource\s+"?aws_instance"?\s+("?)' + re.escape(label) + r"\1", text)
        if head is None:
            raise _Question(f"I cannot copy {plan.resource}.")
        taken = {a.split(".", 1)[1] for a in blocks if a.startswith("aws_instance.")}
        added = "\n".join(
            f'resource "aws_instance" "{_free_name(label, taken)}"{text[head.end() :]}\n'
            for _ in range(int(new or 0) - 1)
        )
    if added:
        newline = "\r\n" if b"\r\n" in raw else "\n"
        added = added.replace("\r\n", "\n").rstrip("\n").replace("\n", newline)
        raw = raw[:end] + (newline * 2 + added).encode() + raw[end:]
    server.path.write_bytes(raw)


def _too_much(plan: ChangePlan) -> str:
    """Refuse a too large wish before any file is written."""
    limits, new, old = limits_from_env(), plan.new_value, plan.old_value
    if plan.change_kind == "instance_type":
        if new not in limits.allowed_types:
            return f"{new} is not an allowed server type"
        return ""
    if not isinstance(new, int) or new < 1:
        return "fewer than one is not possible"
    if plan.change_kind == "count":
        if isinstance(old, int) and new < old:
            return "this would delete servers"
        if new - (old if isinstance(old, int) else 0) > limits.max_new_servers:
            return f"more than {limits.max_new_servers} new servers in one change"
        return ""
    if isinstance(old, int) and new < old:
        return "a disk cannot shrink without losing data"
    if new > limits.max_storage_gb:
        return f"more than {limits.max_storage_gb} GB in one change"
    return ""


def _impact(address: str, snapshot: Path, state: Path) -> dict[str, Any] | None:
    from datetime import UTC, datetime

    from cloudspartanx.dep_graph import build_graph, compute_impact
    from cloudspartanx.snapshot import load_snapshot
    from cloudspartanx.state_map import load_state_map

    snap, entries = load_snapshot(snapshot), load_state_map(state).by_address
    ids = {e.aws_id for a, e in entries.items() if a.split("[", 1)[0] == address and e.aws_id}
    keys = [r["key"] for r in snap["resources"] if r.get("aws_id") in ids and r.get("key")]
    if not keys:
        return None
    graph, now = build_graph(snap), datetime.now(UTC)
    results = [compute_impact(graph, key, snapshot=snap, now=now) for key in keys]
    return max(results, key=lambda r: len(r["direct"]) + len(r["indirect"]))


def _pr_text(result: ChangeResult, request: str) -> tuple[str, str]:
    report = result.report
    assert result.plan is not None and report is not None
    title = result.plan.message[:1].upper() + result.plan.message[1:]
    words = re.sub(r"[`<>@\[\]!|#]", " ", " ".join(request.split()))[:300]
    lines = ["## What was asked", "", f"> {words}", "", f"Read as: {result.plan.message}."]
    if result.read_by == "ai":
        lines.append("An AI model read the request. The program wrote the change.")
    lines += ["", "## What changes", "", "```diff", result.diff.strip(), "```", ""]
    cost = (report.cost or {}).get("label", "no price changes")
    lines += ["## Cost", "", str(cost), ""]
    if report.warnings:
        lines += ["## Warnings", "", *(f"- {w}" for w in report.warnings), ""]
    lines += ["## What was proven", "", f"Result: **{report.outcome}**", ""]
    lines += [f"- `{r.invariant_id}`: {r.outcome}" for r in report.rules]
    if result.impact:
        from cloudspartanx.dep_graph import format_what_this_touches

        lines += ["", format_what_this_touches(result.impact)]
    lines += ["", "> A person must review, merge and deploy this. Nothing was changed in AWS.", ""]
    return title, "\n".join(lines)


def run_change(
    code_dir: Path,
    request: str,
    *,
    output_dir: Path | None = None,
    github: bool = False,
    base_branch: str = "main",
    snapshot: Path | None = None,
    state: Path | None = None,
    provider: Any = None,
    model_name: str = "",
) -> ChangeResult:
    code = Path(code_dir).resolve()
    if not code.is_dir():
        raise ValueError(f"folder not found: {code_dir}")
    servers = read_servers(code)
    if provider is not None:
        from cloudspartanx.change_ai import read_change_with_ai

        plan, reader = read_change_with_ai(request, servers, provider, model_name=model_name)
    else:
        plan, reader = plan_change_request(request, servers), "program"
    if plan.status != "plan":
        outcome = "QUESTION" if plan.status == "question" else "REFUSED"
        return ChangeResult(outcome, plan.message, plan, reader)
    if plan.change_kind == "count" and servers[plan.resource].get("count") is None:
        return ChangeResult(
            "QUESTION", f"The number of servers in {plan.resource} is not known.", plan, reader
        )
    if plan.change_kind != "new_disk_gb" and plan.new_value == plan.old_value:
        return ChangeResult("QUESTION", f"Nothing to do: {plan.message}.", plan, reader)
    if too_much := _too_much(plan):
        return ChangeResult(BLOCK, f"{plan.message}: {too_much}.", plan, reader)

    root = common_source_root(code, expand_folder(code))
    subdir = code.relative_to(root).as_posix()
    dirs = source_dirs(root, code)
    with tempfile.TemporaryDirectory(prefix="cloudspartanx-change-") as tmp:
        # Both sides are copies, so the result does not depend on where the folder lies.
        old, new = Path(tmp) / "old", Path(tmp) / "new"
        copy_source(root, old, subdir, dirs)
        copy_source(root, new, subdir, dirs)
        try:
            write_change(plan, new / subdir)
        except _Question as exc:
            return ChangeResult("QUESTION", str(exc), plan, reader)
        report = check_folders(old / subdir, new / subdir)
        result = ChangeResult(report.outcome, plan.message, plan, reader, report)
        result.diff = _unified_diff(old, new, dirs)
        if snapshot is not None and state is not None:
            result.impact = _impact(plan.resource, Path(snapshot), Path(state))
            if result.impact is None:
                result.notes.append("Impact: this server is not in the snapshot.")
        title, body = _pr_text(result, request)
        if output_dir is not None:
            out = Path(output_dir)
            out.mkdir(parents=True, exist_ok=True)
            (out / "patch.diff").write_text(result.diff, encoding="utf-8", newline="\n")
            (out / "pr_body.md").write_text(body, encoding="utf-8", newline="\n")
        if github and report.outcome != PASS:
            result.notes.append("No pull request: only a Pass opens one.")
        elif github:
            top = subprocess.run(
                ["git", "rev-parse", "--show-toplevel"],
                cwd=code,
                check=True,
                capture_output=True,
                text=True,
            )
            repo = Path(top.stdout.strip()).resolve()
            result.pr_url = propose_fix(
                old,
                new,
                None,
                problem_summary="",
                change_text=(title, body),
                github=True,
                repo_root=repo,
                target_subdir=root.relative_to(repo).as_posix(),
                branch_name="cloudspartanx/change",
                base_branch=base_branch,
                is_demo=False,
                dl_modules_dir=code / ".terraform" / "modules",
                code_subdir=subdir,
            ).pr_url
    return result


def format_change(result: ChangeResult) -> str:
    if result.outcome == "QUESTION":
        return f"Question: {result.message}\nNothing was changed."
    if result.outcome == "REFUSED":
        return f"Refused: {result.message}\nNothing was changed."
    lines = [f"Plan: {result.message}"]
    if result.read_by == "ai":
        lines.append("An AI model read your request. Read the plan above with care.")
    if result.report is None:
        return "\n".join([*lines, "Outcome: Block", "Nothing was changed."])
    lines += [result.report.format_plain(), "", result.diff.rstrip(), ""]
    if result.impact:
        from cloudspartanx.dep_graph import format_what_this_touches

        lines += [format_what_this_touches(result.impact), ""]
    lines += result.notes
    lines.append(f"Pull request: {result.pr_url}" if result.pr_url else "Your files are unchanged.")
    return "\n".join(lines)
