"""Rule-based (no AI) repairs of single settings, encryption of a bucket and open ports (Phase 17).

The program writes the change into a copy of the code, the real checker decides, and only a Pass
is a fix. Where a change needs a person, this module says why and gives a written plan.
"""

from __future__ import annotations

import ipaddress
import re
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from core.terraform_model.hcl.ast import Attribute, Block
from core.terraform_model.hcl.errors import HclLimitError, HclSyntaxError
from core.terraform_model.hcl.parser import parse_file

from cloudspartanx.checker import PASS, CheckReport, check_folders
from cloudspartanx.rules import _is_wide_public_cidr
from cloudspartanx.safe_directions import SAFE_DIRECTIONS

NEEDS_PERSON: Final = "NEEDS_PERSON"
NOTHING: Final = "NOTHING_TO_DO"
RULE_NOTICE: Final = "made by a rule, not by AI"
ENCRYPTION_FILE: Final = "s3_default_encryption.tf"

_SETTINGS: Final = {
    "RDS_PUBLICLY_ACCESSIBLE": ("aws_db_instance", "publicly_accessible"),
    "RDS_NO_BACKUPS": ("aws_db_instance", "backup_retention_period"),
    "RDS_NO_DELETION_PROTECTION": ("aws_db_instance", "deletion_protection"),
    "KMS_ROTATION_DISABLED": ("aws_kms_key", "enable_key_rotation"),
    "CLOUDTRAIL_NOT_LOGGING": ("aws_cloudtrail", "enable_logging"),
}
BUCKET_ENCRYPTION: Final = "S3_DEFAULT_ENCRYPTION_MISSING"
# None: every port except the two web ports.
_PORT_FINDINGS: Final[dict[str, tuple[int, ...] | None]] = {
    "RDP_OPEN_TO_INTERNET": (3389,),
    "DATABASE_PORT_OPEN_TO_INTERNET": (1433, 1521, 3306, 5432, 6379, 27017),
    "PORT_OPEN_TO_INTERNET": None,
}
_REPLACE_STEPS: Final = (
    "Take a snapshot or backup of the existing resource.",
    "Create a new encrypted one from that copy.",
    "Switch over, check the data, and only then remove the old one.",
)
_ACCESS_STEPS: Final = (
    "Write down who and what uses this access today.",
    "Narrow the rule to that list only.",
    "Run the check command on your change and try every user before you apply it.",
)
PLAN_ONLY: Final[dict[str, tuple[str, tuple[str, ...]]]] = {
    "RDS_STORAGE_UNENCRYPTED": ("encrypting an existing database replaces it", _REPLACE_STEPS),
    "EBS_VOLUME_UNENCRYPTED": ("encrypting an existing disk replaces it", _REPLACE_STEPS),
    "VPC_FLOW_LOGS_MISSING": (
        "flow logs need a role and a place to write to",
        (
            "Create a log group or a bucket for the flow logs.",
            "Create a role that may only write there.",
            "Add the aws_flow_log resource for the network, then run the check command.",
        ),
    ),
    "IAM_FULL_ADMIN": ("an access rule needs a person", _ACCESS_STEPS),
    "IAM_ROLE_PUBLIC_TRUST": ("an access rule needs a person", _ACCESS_STEPS),
    "LAMBDA_PUBLIC_POLICY": ("an access rule needs a person", _ACCESS_STEPS),
    "LAMBDA_PUBLIC_URL_NO_AUTH": ("an access rule needs a person", _ACCESS_STEPS),
}
REPAIR_TYPES: Final = frozenset({*_SETTINGS, *_PORT_FINDINGS, BUCKET_ENCRYPTION})
_RISKS: Final = {
    "RDS_PUBLICLY_ACCESSIBLE": (
        "People and programs that connect from outside the private network lose access."
    ),
    "RDS_NO_BACKUPS": "Turning on backups can restart the database, with a short outage.",
    "RDS_NO_DELETION_PROTECTION": (
        "Nobody can delete the database, also not terraform destroy, until this is off again."
    ),
    "KMS_ROTATION_DISABLED": "No restart. AWS adds new key material every year.",
    "CLOUDTRAIL_NOT_LOGGING": "No restart. The log files cost storage again.",
    BUCKET_ENCRYPTION: "No restart. Objects already stored are not encrypted by this change.",
}
_LITERAL: Final = re.compile(rb"true|false|[0-9]+")


class NeedsPersonError(Exception):
    """The program cannot make this change safely. The text says why."""


@dataclass(frozen=True)
class RepairResult:
    outcome: str  # PASS | NEEDS_PERSON | NOTHING_TO_DO | BLOCK | NOT_CHECKED
    address: str
    finding_type: str
    reasons: tuple[str, ...] = ()
    plan: tuple[str, ...] = ()
    risk: str = ""
    doc_url: str = ""
    fixed_dir: Path | None = None
    report: CheckReport | None = None
    files: tuple[str, ...] = field(default=())


@dataclass
class _File:
    name: str
    data: bytes  # with "\n" line ends
    crlf: bool


def _read(folder: Path) -> list[_File]:
    out = []
    for path in sorted(folder.glob("*.tf")):
        raw = path.read_bytes()
        out.append(_File(path.name, raw.replace(b"\r\n", b"\n"), b"\r\n" in raw))
    return out


def _blocks(files: list[_File]) -> list[tuple[_File, Block]]:
    found = []
    for item in files:
        try:
            body = parse_file(item.data.decode("utf-8"), item.name)
        except (UnicodeDecodeError, HclSyntaxError, HclLimitError) as exc:
            raise NeedsPersonError(f"{item.name} cannot be read") from exc
        found += [(item, b) for b in body.items if isinstance(b, Block) and b.type == "resource"]
    return found


def _labels(block: Block) -> list[str]:
    return [label.value for label in block.labels]


def _find(files: list[_File], address: str) -> tuple[_File, Block]:
    if address.startswith("module."):
        raise NeedsPersonError("the resource is inside a module, which other code may use too")
    if "[" in address:
        raise NeedsPersonError("the resource uses count or for_each")
    found = [(f, b) for f, b in _blocks(files) if _labels(b) == address.split(".")]
    if len(found) != 1:
        raise NeedsPersonError(f"{address} is not in this code folder exactly once")
    file, block = found[0]
    if _attribute(block, "count") or _attribute(block, "for_each"):
        raise NeedsPersonError("the resource uses count or for_each")
    return file, block


def _attribute(block: Block, name: str) -> Attribute | None:
    return next((i for i in block.body.items if isinstance(i, Attribute) and i.name == name), None)


def _source(file: _File, attribute: Attribute) -> bytes:
    rng = attribute.expr.range
    return file.data[rng.start_byte : rng.end_byte]


def _replace(file: _File, attribute: Attribute, text: str) -> None:
    rng = attribute.expr.range
    file.data = file.data[: rng.start_byte] + text.encode() + file.data[rng.end_byte :]


def _insert(file: _File, block: Block, line: str) -> None:
    """Add one setting as the last line of a block."""
    end = block.range.end_byte - 1  # the closing brace
    if block.one_line:
        brace = file.data.index(b"{", block.type_range.start_byte)
        inner = file.data[brace + 1 : end].strip()
        body = (b"\n  " + inner if inner else b"") + b"\n  " + line.encode() + b"\n"
        file.data = file.data[: brace + 1] + body + file.data[end:]
        return
    start = file.data.rfind(b"\n", 0, end) + 1
    if file.data[start:end].strip():
        start, line_text = end, f"\n  {line}\n"
    else:
        line_text = f"  {line}\n"
    file.data = file.data[:start] + line_text.encode() + file.data[start:]


def set_setting(file: _File, block: Block, name: str, text: str) -> bool:
    """Set one plain setting of one block. False: it already has this value."""
    current = _attribute(block, name)
    if current is None:
        _insert(file, block, f"{name} = {text}")
        return True
    old = _source(file, current)
    if old == text.encode():
        return False
    if not _LITERAL.fullmatch(old):
        raise NeedsPersonError(f"{name} comes from a variable, a module or an expression")
    _replace(file, current, text)
    return True


def set_in_text(text: str, resource_type: str, name: str, attribute: str, value: str) -> str:
    """The same edit on one file's text, for the plan-fix command."""
    file = _File("main.tf", text.encode("utf-8").replace(b"\r\n", b"\n"), "\r\n" in text)
    mine = [(f, b) for f, b in _blocks([file]) if _labels(b)[:1] == [resource_type]]
    if name:
        mine = [(f, b) for f, b in mine if _labels(b)[1:] == [name]]
    if len(mine) != 1:
        raise NeedsPersonError(
            f"the file has {len(mine)} {resource_type} resources; name exactly one with --name"
        )
    _, block = mine[0]
    if _attribute(block, "count") or _attribute(block, "for_each"):
        raise NeedsPersonError("the resource uses count or for_each")
    set_setting(file, block, attribute, value)
    out = file.data.decode("utf-8")
    return out.replace("\n", "\r\n") if file.crlf else out


def _encrypt_bucket(files: list[_File], address: str) -> bool:
    file, block = _find(files, address)
    if _labels(block)[0] != "aws_s3_bucket":
        raise NeedsPersonError(f"{address} is not a bucket")
    if any(
        isinstance(i, Block) and i.type == "server_side_encryption_configuration"
        for i in block.body.items
    ):
        return False
    name = _labels(block)[1]
    for other_file, other in _blocks(files):
        if _labels(other)[0] != "aws_s3_bucket_server_side_encryption_configuration":
            continue
        target = _attribute(other, "bucket")
        text = _source(other_file, target).decode() if target else ""
        if text in (f"{address}.id", f"{address}.bucket"):
            return False
        if not re.fullmatch(r"aws_s3_bucket\.[\w-]+\.(id|bucket)", text):
            raise NeedsPersonError("an encryption setting names its bucket in a way not seen")
        if _labels(other)[1] == name:
            raise NeedsPersonError(f"an encryption setting named {name} is for another bucket")
    new = (
        f'resource "aws_s3_bucket_server_side_encryption_configuration" "{name}" {{\n'
        f"  bucket = {address}.id\n"
        "  rule {\n"
        "    apply_server_side_encryption_by_default {\n"
        '      sse_algorithm = "AES256"\n'
        "    }\n"
        "  }\n"
        "}\n"
    ).encode()
    existing = next((f for f in files if f.name == ENCRYPTION_FILE), None)
    if existing is None:
        files.append(_File(ENCRYPTION_FILE, new, file.crlf))
    else:
        existing.data = existing.data.rstrip(b"\n") + b"\n\n" + new
    return True


def _port_blocks(file: _File, block: Block, kind: str) -> list[Block]:
    """The parts of a resource that open a port to the inside."""
    if kind == "aws_security_group":
        if any(isinstance(i, Block) and i.type == "dynamic" for i in block.body.items):
            raise NeedsPersonError("the rules are built by a loop")
        if _attribute(block, "ingress"):
            raise NeedsPersonError("the rules are written as a list")
        return [i for i in block.body.items if isinstance(i, Block) and i.type == "ingress"]
    if kind == "aws_vpc_security_group_ingress_rule":
        return [block]
    if kind == "aws_security_group_rule":
        direction = _attribute(block, "type")
        return [block] if direction and _source(file, direction) == b'"ingress"' else []
    raise NeedsPersonError("the resource is not a security group or one of its rules")


def _number(file: _File, block: Block, name: str) -> int | None:
    attribute = _attribute(block, name)
    if attribute is None:
        return None
    text = _source(file, attribute)
    if not text.isdigit():
        raise NeedsPersonError(f"{name} is not a plain number")
    return int(text)


def _public_sources(file: _File, block: Block, name: str) -> bool:
    """Whether this argument lets the whole internet in."""
    attribute = _attribute(block, name)
    if attribute is None:
        return False
    text = _source(file, attribute).decode().strip()
    listed = name.endswith("blocks")
    pattern = r'\[\s*("[^"$]*"\s*,?\s*)*\]' if listed else r'"[^"$]*"'
    if not re.fullmatch(pattern, text):
        raise NeedsPersonError(f"{name} comes from a variable or an expression")
    return any(_is_wide_public_cidr(c) for c in re.findall(r'"([^"]*)"', text))


def _narrow_ports(files: list[_File], address: str, finding_type: str, allowed: str) -> bool:
    try:
        network = ipaddress.ip_network(allowed)
    except ValueError as exc:
        raise ValueError("--allowed-range is not an address range like 10.0.0.0/8") from exc
    if network.prefixlen < 8:
        raise ValueError("--allowed-range is too wide")
    wanted = _PORT_FINDINGS[finding_type]
    file, block = _find(files, address)
    kind = _labels(block)[0]
    changes: list[tuple[Attribute, str]] = []
    for part in _port_blocks(file, block, kind):
        low, high = _number(file, part, "from_port"), _number(file, part, "to_port")
        names = (
            ("cidr_ipv4", "cidr_ipv6")
            if kind == "aws_vpc_security_group_ingress_rule"
            else ("cidr_blocks", "ipv6_cidr_blocks")
        )
        public = [n for n in names if _public_sources(file, part, n)]
        if not public:
            continue
        if low is None or high is None:
            raise NeedsPersonError("a public rule opens every port")
        if wanted is None:
            hit = not (low == high and low in (80, 443))
        else:
            hit = any(low <= port <= high for port in wanted)
        if not hit:
            continue
        if low <= 80 <= high or low <= 443 <= high:
            raise NeedsPersonError("the rule also opens a web port")
        for name in public:
            attribute = _attribute(part, name)
            assert attribute is not None
            same_family = ("ipv6" in name) == (network.version == 6)
            if name.endswith("blocks"):
                changes.append((attribute, f'["{network}"]' if same_family else "[]"))
            elif same_family:
                changes.append((attribute, f'"{network}"'))
            else:
                raise NeedsPersonError("the allowed range is of the other address family")
    for attribute, text in sorted(changes, key=lambda c: -c[0].expr.range.start_byte):
        _replace(file, attribute, text)
    return bool(changes)


def repair(
    code_dir: Path,
    address: str,
    finding_type: str,
    *,
    allowed_range: str | None = None,
    dst_dir: Path | None = None,
) -> RepairResult:
    """Repair one finding in a copy of the code, and let the checker judge it."""

    def person(reason: str, steps: tuple[str, ...] = ()) -> RepairResult:
        plan = steps or (f"Change {address} by hand, then run the check command on your change.",)
        return RepairResult(NEEDS_PERSON, address, finding_type, (reason,), plan)

    from cloudspartanx import cloud_fix

    other = cloud_fix.is_other_cloud(address)
    ports = finding_type in (cloud_fix.TYPES - cloud_fix.STORAGE_TYPES if other else _PORT_FINDINGS)
    if finding_type in PLAN_ONLY:
        return person(*PLAN_ONLY[finding_type])
    if finding_type not in (cloud_fix.TYPES if other else REPAIR_TYPES):
        return person("there is no rule that repairs this finding")
    if ports and not allowed_range:
        return person(
            "the addresses that still need access are not known; give --allowed-range",
            ("Find out which addresses use this port.", "Run again with --allowed-range."),
        )
    source = Path(code_dir)
    files = _read(source)
    before = {f.name: f.data for f in files}
    risk, doc_url = _RISKS.get(finding_type, ""), ""
    try:
        if other and ports:
            risk = f"Everyone outside {allowed_range} loses access on these ports."
            changed = cloud_fix.narrow_ports(files, address, finding_type, str(allowed_range))
        elif other:
            risk = "Programs that read these files without signing in lose access."
            changed = cloud_fix.close_storage(files, address, finding_type)
        elif finding_type in _SETTINGS:
            kind, name = _SETTINGS[finding_type]
            spec = SAFE_DIRECTIONS[(kind, name)]
            doc_url = spec.doc_url
            file, block = _find(files, address)
            if _labels(block)[0] != kind:
                raise NeedsPersonError(f"{address} is not a {kind}")
            current = _attribute(block, name)
            enough = (
                current is not None
                and name == "backup_retention_period"
                and _source(file, current).isdigit()
                and int(_source(file, current)) >= int(spec.safe_value)
            )
            changed = not enough and set_setting(file, block, name, str(spec.safe_value).lower())
        elif finding_type == BUCKET_ENCRYPTION:
            changed = _encrypt_bucket(files, address)
        else:
            risk = f"Everyone outside {allowed_range} loses access on these ports."
            changed = _narrow_ports(files, address, finding_type, str(allowed_range))
    except (NeedsPersonError, ValueError) as exc:
        return person(str(exc))
    if not changed:
        return RepairResult(NOTHING, address, finding_type, ("the code is already safe",))

    out = Path(dst_dir) if dst_dir else Path(tempfile.mkdtemp(prefix="csx-repair-"))
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(source, out, ignore=shutil.ignore_patterns(".git", ".terraform"))
    touched = []
    for item in files:
        if before.get(item.name) != item.data:
            data = item.data.replace(b"\n", b"\r\n") if item.crlf else item.data
            (out / item.name).write_bytes(data)
            touched.append(item.name)
    report = check_folders(source, out)
    return RepairResult(
        report.outcome,
        address,
        finding_type,
        tuple(report.reasons if report.outcome == PASS else report.not_checked or report.reasons),
        risk=risk,
        doc_url=doc_url,
        fixed_dir=out,
        report=report,
        files=tuple(touched),
    )
