"""Our own ``check`` and guardian look at the Terraform code of the platform.

``python tools/platform_review.py`` runs both over ``deploy/terraform``, for both stages, and
exits 1 for anything that is not in ``terraform.review.json`` beside it with a reason, and for
an entry that no longer happens. Nothing is planned or applied, and no cloud is asked.

The guardian reads what a scan of an account saw. Here it reads what the code would make, and only
for the kinds of things the code makes. Every other read stays "not asked", so those checks say
that they did not run. Nothing is ever called clean because nobody looked.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import re
import shutil
import sys
import tempfile
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.terraform_model.normalization import normalize_directory

from cloudspartanx.capacity import nested_blocks, value_of
from cloudspartanx.cli import main as cloudspartanx
from cloudspartanx.guardian_checks import run_all_checks

ROOT = Path(__file__).resolve().parents[1]
PLATFORM = ROOT / "deploy" / "terraform"
STAGES = ("test", "production")
_NOW = datetime(2027, 1, 1, tzinfo=UTC)
# The state "before": one empty network. So the check judges everything else as new.
_BEFORE = 'resource "aws_vpc" "this" {\n  cidr_block = "10.40.0.0/16"\n}\n'


def check_lines(folder: Path) -> list[str]:
    """What ``cloudspartanx check`` does not pass."""
    with tempfile.TemporaryDirectory() as made:
        before = Path(made) / "before"
        before.mkdir()
        for name in ("versions.tf", "variables.tf", ".terraform.lock.hcl"):
            if (folder / name).is_file():
                shutil.copy(folder / name, before / name)
        (before / "network.tf").write_text(_BEFORE, encoding="utf-8", newline="\n")
        report = Path(made) / "report.json"
        with contextlib.redirect_stdout(io.StringIO()):
            cloudspartanx(["check", "--old", str(before), "--new", str(folder),
                           "--json", str(report)])  # fmt: skip
        told = json.loads(report.read_text(encoding="utf-8"))
    lines = [str(line) for line in told.get("not_checked") or []]
    for rule in told.get("rules") or []:
        if rule["outcome"] not in ("PASS", "UNSUPPORTED"):
            lines.append(f"{rule['invariant_id']} {rule['outcome']}: {rule['reason']}")
    return sorted(set(lines))


class _Unknown:
    """A value that is written in the code and only known when it is applied."""


def _get(attrs: Any, name: str, default: Any) -> Any:
    """The value in the code; what AWS takes when nothing is written; or _Unknown."""
    if name not in attrs:
        return default
    value = value_of(attrs[name])
    return _Unknown if value is None else value


def _record(service: str, kind: str, name: str, attrs: dict[str, Any], tags: Any = None) -> dict:
    return {
        "key": f"arn:code:{service}:{kind}:{name}",
        "service": service,
        "resource_type": kind,
        "name": name,
        "attributes": {k: v for k, v in attrs.items() if v is not _Unknown},
        "tags": tags,
    }


def _default_tags(folder: Path, variables: dict[str, str]) -> dict[str, str] | None:
    """The ``default_tags`` of the provider, which AWS puts on every resource that takes tags."""
    text = (folder / "versions.tf").read_text(encoding="utf-8")
    block = re.search(r"default_tags\s*\{\s*tags\s*=\s*\{(.*?)\}", text, flags=re.S)
    if not block:
        return {}
    tags = {}
    for key, raw in re.findall(r"^\s*(\w+)\s*=\s*(\S.*?)\s*$", block.group(1), flags=re.M):
        tags[key] = variables.get(raw.removeprefix("var."), raw.strip('"'))
    return tags


def snapshot_of_code(folder: Path, stage: str) -> dict[str, Any]:
    """What a scan would see of the things this code makes."""
    variables = {"stage": stage, "owner": "the owner named at apply"}
    norm = normalize_directory(folder, variables, now=_NOW)
    if norm.resources is None:
        raise ValueError("the Terraform code cannot be read")
    default = _default_tags(folder, variables)
    records: list[dict] = []
    for res in norm.resources:
        where, attrs, kind = res.address, res.attributes, res.resource_type
        if kind == "aws_db_instance":
            records.append(
                _record(
                    "rds",
                    "db_instance",
                    where,
                    {
                        "publicly_accessible": _get(attrs, "publicly_accessible", False),
                        "storage_encrypted": _get(attrs, "storage_encrypted", False),
                        "backup_retention_period": _get(attrs, "backup_retention_period", 0),
                        "deletion_protection": _get(attrs, "deletion_protection", False),
                        "multi_az": _get(attrs, "multi_az", False),
                        "db_instance_class": _get(attrs, "instance_class", _Unknown),
                    },
                    default,
                )
            )
        elif kind in ("aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_egress_rule"):
            entry = {
                "is_egress": kind.endswith("egress_rule"),
                "ip_protocol": _get(attrs, "ip_protocol", _Unknown),
                "from_port": _get(attrs, "from_port", None),
                "to_port": _get(attrs, "to_port", None),
                "cidr_ipv4": _get(attrs, "cidr_ipv4", None),
                "cidr_ipv6": _get(attrs, "cidr_ipv6", None),
            }
            if _Unknown in (entry["cidr_ipv4"], entry["cidr_ipv6"]):
                del entry["is_egress"]  # who may come in is not known, so the rule is not judged
            records.append(_record("ec2", "security_group_rule", where, entry))
        elif kind == "aws_subnet":
            public = _get(attrs, "map_public_ip_on_launch", False)
            records.append(_record("ec2", "subnet", where, {"map_public_ip_on_launch": public}))
        elif kind == "aws_kms_key":
            records.append(
                _record(
                    "kms",
                    "key",
                    where,
                    {
                        "key_manager": "CUSTOMER",
                        "key_state": "Enabled",
                        "key_spec": _get(attrs, "customer_master_key_spec", "SYMMETRIC_DEFAULT"),
                        "rotation_enabled": _get(attrs, "enable_key_rotation", False),
                    },
                )
            )
        elif kind == "aws_nat_gateway":
            records.append(_record("ec2", "nat_gateway", where, {"vpc_id": "platform"}))
        elif kind == "aws_launch_template":
            # The provider's default tags do not reach the machines of a node group.
            tags: dict[str, Any] = {}
            for block in nested_blocks(attrs, "tag_specifications") or []:
                written = value_of(block.get("tags"))
                known = dict(written) if isinstance(written, Mapping) else None
                tags[str(value_of(block.get("resource_type")))] = known
            server = {"instance_type": _Unknown, "state": "running", "vpc_id": "platform"}
            records.append(_record("ec2", "instance", where, server, tags.get("instance", {})))
            for disk in nested_blocks(attrs, "block_device_mappings") or []:
                for ebs in nested_blocks(disk, "ebs") or []:
                    records.append(
                        _record(
                            "ec2",
                            "volume",
                            where,
                            {
                                "encrypted": _get(ebs, "encrypted", False),
                                "volume_type": _get(ebs, "volume_type", "gp2"),
                                "size": _get(ebs, "volume_size", _Unknown),
                                "attached_instance_ids": ["node"],
                            },
                        )
                    )
    # The machine type of the nodes stands on the node group, not on the launch template.
    for res in norm.resources:
        if res.resource_type == "aws_eks_node_group":
            types = value_of(res.attributes.get("instance_types"))
            for record in records:
                if (
                    record["resource_type"] == "instance"
                    and isinstance(types, tuple | list)
                    and types
                ):
                    record["attributes"]["instance_type"] = str(types[0])
    read = (
        "ec2:security_group_rules ec2:subnets ec2:instances ec2:volumes ec2:nat_gateways "
        "rds:db_instances kms:keys"
    )
    return {"coverage": {name: "complete" for name in read.split()}, "resources": records}


def guardian_lines(folder: Path, stage: str) -> list[str]:
    result = run_all_checks(snapshot_of_code(folder, stage))
    lines = [f"{f['check_id']}: {f['resource_key'].split(':', 4)[-1]}" for f in result["findings"]]
    lines += [f"{n['check_id']} not checked: {n['reason']}" for n in result["not_checked"]]
    return sorted(set(lines))


def review(folder: Path) -> tuple[dict[str, list[str]], list[str]]:
    """The lines of both, and what does not fit the list."""
    found = {"check": check_lines(folder), "guardian": []}
    for stage in STAGES:
        found["guardian"] = sorted(set(found["guardian"]) | set(guardian_lines(folder, stage)))
    # Beside the folder, so the check does not take the list for a part of the code.
    beside = folder.with_name(f"{folder.name}.review.json")
    listed = json.loads(beside.read_text(encoding="utf-8"))["accepted"]
    used = [False] * len(listed)
    wrong = []
    for source, lines in found.items():
        for line in lines:
            hits = [
                i
                for i, entry in enumerate(listed)
                if entry["from"] == source
                and re.fullmatch(re.escape(entry["match"]).replace(r"\*", ".*"), line)
            ]
            for i in hits:
                used[i] = True
            if not hits:
                wrong.append(f"{source}: not in the list: {line}")
    for i, entry in enumerate(listed):
        if not str(entry.get("why", "")).strip():
            wrong.append(f"{entry['from']}: no reason for: {entry['match']}")
        elif not used[i]:
            wrong.append(f"{entry['from']}: listed and no longer happens: {entry['match']}")
    return found, wrong


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--folder", type=Path, default=PLATFORM)
    found, wrong = review(parser.parse_args(argv).folder)
    for source, lines in found.items():
        print(f"{source}: {len(lines)} lines that are not a pass, each needs a reason")
    for line in wrong:
        print(line)
    if wrong:
        print("Next: repair the code, or write the line and the reason into terraform.review.json.")
        return 1
    print("Every line has its reason in the list. This is not a pass of the code.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
