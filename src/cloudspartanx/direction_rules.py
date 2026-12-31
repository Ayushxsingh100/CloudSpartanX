"""Judge the safe directions of single settings in a Terraform change (Phase 17).

A setting that moves the safe way is a Pass, and the opposite way is a Block. Everything that is
not exactly one of these keeps its answer. Only values written out in the code are judged: a value
from a variable or a loop stays with the rest of the checker.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from core.terraform_model.security_rules import index_rules

from cloudspartanx.rules import _is_wide_public_cidr, normalize_for_rules
from cloudspartanx.safe_directions import SAFE_DIRECTIONS, judge_direction

PASS: Final = "PASS"
BLOCK: Final = "BLOCK"
NOT_CHECKED: Final = "NOT_CHECKED"

_BUCKET: Final = "aws_s3_bucket"
ENCRYPTION_TYPE: Final = "aws_s3_bucket_server_side_encryption_configuration"
_INLINE_ENCRYPTION: Final = "server_side_encryption_configuration[0]"
_MANY: Final = ("count", "for_each", "provider")
_BUCKET_REF: Final = re.compile(r"(aws_s3_bucket\.[A-Za-z_][\w-]*)\.(?:id|bucket)")
_PLAIN_ENCRYPTION: Final = re.compile(
    r"rule\s*\{\s*apply_server_side_encryption_by_default\s*\{\s*"
    r'sse_algorithm\s*=\s*"(?:AES256|aws:kms|aws:kms:dsse)"\s*\}\s*'
    r"(?:bucket_key_enabled\s*=\s*(?:true|false)\s*)?\}"
)
_UNKNOWN: Final = object()
_WEB_PORTS: Final = (80, 443)
_COMMENT: Final = re.compile(r"/\*.*?\*/|(?:#|//)[^\n]*", re.DOTALL)
_IGNORED: Final = re.compile(r"\bignore_changes\s*=\s*(all\b|\[[^\]]*\])")
# AWS turns rotation on only for its ordinary keys. These settings can make a key a special one.
_ORDINARY_KEY: Final = {
    "customer_master_key_spec": '"SYMMETRIC_DEFAULT"',
    "key_usage": '"ENCRYPT_DECRYPT"',
    "custom_key_store_id": None,
    "xks_key_id": None,
}
_NO_CONNECTION: Final = frozenset({"backup_retention_period", "deletion_protection"})

Source = Mapping[str, tuple[str, dict[str, str], str, int]]


@dataclass
class DirectionReport:
    results: list[tuple[str, str, str]] = field(default_factory=list)  # address, outcome, reason
    judged: set[str] = field(default_factory=set)  # open items of the checker that are answered
    quiet: set[str] = field(default_factory=set)  # changed in a way no connection can notice


def _value(text: str | None, default: Any) -> Any:
    """The value a setting has: what is written, or the provider default when it is missing."""
    if text is None:
        return _UNKNOWN if default is None else default
    if text in ("true", "false"):
        return text == "true"
    if text.isdigit():
        return int(text)
    return _UNKNOWN


def _ignored_changes(old: Source, new: Source, report: DirectionReport) -> None:
    """Terraform does not apply a change that ``ignore_changes`` names, so it repairs nothing."""
    for addr in sorted(set(old) & set(new)):
        before, after = old[addr][1], new[addr][1]
        changed = {
            k.split("[")[0] for k in set(before) | set(after) if before.get(k) != after.get(k)
        }
        changed -= {"lifecycle", "tags", "tags_all"}
        text = " ".join(v for k, v in after.items() if k.startswith("lifecycle"))
        found = _IGNORED.search(_COMMENT.sub(" ", text))
        if not found:
            continue
        names = set(re.findall(r"[A-Za-z_]\w*", found.group(1)))
        ignored = changed if "all" in names else changed & names
        for name in sorted(ignored):
            report.results.append(
                (addr, NOT_CHECKED, f"{name}: Terraform ignores this change (ignore_changes)")
            )


def _special_key(attrs: Mapping[str, str]) -> bool:
    return any(attrs.get(name, usual) != usual for name, usual in _ORDINARY_KEY.items())


def _settings(old: Source, new: Source, report: DirectionReport) -> None:
    for addr in sorted(set(old) & set(new)):
        rtype, old_attrs = old[addr][0], old[addr][1]
        new_attrs = new[addr][1]
        if new[addr][0] != rtype or any(k in old_attrs or k in new_attrs for k in _MANY):
            continue
        answered: set[str] = set()
        for (kind, name), spec in sorted(SAFE_DIRECTIONS.items()):
            # Database encryption has its own rule in rules.py.
            if kind != rtype or name == "storage_encrypted":
                continue
            before, after = old_attrs.get(name), new_attrs.get(name)
            if before == after:
                continue
            old_value, new_value = _value(before, spec.default), _value(after, spec.default)
            if old_value is _UNKNOWN or new_value is _UNKNOWN:
                report.results.append(
                    (addr, NOT_CHECKED, f"{name}: the value before or after is not certain")
                )
                continue
            if old_value == new_value and type(old_value) is type(new_value):
                outcome = PASS
            else:
                outcome = judge_direction(rtype, name, old_value, new_value)
                if outcome == PASS and spec.replaces:
                    outcome = NOT_CHECKED  # AWS would replace the resource and its data
            if outcome == PASS and name == "enable_key_rotation" and _special_key(new_attrs):
                outcome = NOT_CHECKED  # AWS refuses rotation for such a key
            was = str(old_value).lower() + ("" if before is not None else " (provider default)")
            now = str(new_value).lower() + ("" if after is not None else " (provider default)")
            report.results.append((addr, outcome, f"{name}: {was} to {now}"))
            if outcome != NOT_CHECKED:
                answered.add(name)
                report.judged.add(f"changed attribute not judged: {addr}.{name}")
        changed = {
            k
            for k in set(old_attrs) | set(new_attrs)
            if k != "tags" and old_attrs.get(k) != new_attrs.get(k)
        }
        if changed and changed <= answered and changed <= _NO_CONNECTION:
            report.quiet.add(addr)
        if changed and changed <= answered:
            report.judged.add(f"unsupported resource changed: {addr} ({rtype})")


def _encrypted_bucket(attrs: Mapping[str, str]) -> str:
    """The bucket address of an encryption resource, or "" when it is not plain to see."""
    found = _BUCKET_REF.fullmatch(attrs.get("bucket", ""))
    return found.group(1) if found else ""


def _encryption_of(res: Source, bucket: str) -> tuple[list[str], bool]:
    """(encryption resources of this bucket, whether another one has an unclear bucket)."""
    mine, unclear = [], False
    for addr, entry in res.items():
        if entry[0] != ENCRYPTION_TYPE:
            continue
        target = _encrypted_bucket(entry[1])
        if target == bucket:
            mine.append(addr)
        elif not target:
            unclear = True
    return mine, unclear


def _bucket_encryption(old: Source, new: Source, report: DirectionReport) -> None:
    for bucket in sorted(set(old) & set(new)):
        if old[bucket][0] != _BUCKET or new[bucket][0] != _BUCKET:
            continue
        if any(k in old[bucket][1] or k in new[bucket][1] for k in _MANY):
            continue
        had, old_unclear = _encryption_of(old, bucket)
        has, new_unclear = _encryption_of(new, bucket)
        inline_before = _INLINE_ENCRYPTION in old[bucket][1]
        inline_after = _INLINE_ENCRYPTION in new[bucket][1]
        if old_unclear or new_unclear:
            continue
        if (had or inline_before) and not (has or inline_after):
            report.results.append((bucket, BLOCK, "default encryption of the bucket is removed"))
            report.judged.update(
                f"unsupported resource removed: {a} ({ENCRYPTION_TYPE})" for a in had
            )
            report.judged.add(
                f"changed attribute not judged: {bucket}.server_side_encryption_configuration"
            )
        elif not had and not inline_before and not inline_after and len(has) == 1:
            attrs = new[has[0]][1]
            if set(attrs) == {"bucket", "rule[0]"} and _PLAIN_ENCRYPTION.fullmatch(
                attrs["rule[0]"]
            ):
                report.results.append((has[0], PASS, "default encryption of the bucket is added"))
                report.judged.add(f"unsupported resource added: {has[0]} ({ENCRYPTION_TYPE})")


def _opened_ports(old_dir: Path, new_dir: Path, report: DirectionReport) -> None:
    """A port that only private addresses reached is now open to the internet: a Block."""
    old_groups = index_rules(normalize_for_rules(old_dir))
    for group, rules in sorted(index_rules(normalize_for_rules(new_dir)).items()):
        before = old_groups.get(group)
        if before is None:
            continue
        for rule in rules.ingress:
            ports = (rule.from_port, rule.to_port)
            if not rule.determinate or rule.unsupported or ports in [(p, p) for p in _WEB_PORTS]:
                continue
            public = [
                c for c in (*rule.ipv4_sources, *rule.ipv6_sources) if _is_wide_public_cidr(c)
            ]
            same = [
                r
                for r in before.ingress
                if (r.protocol, r.from_port, r.to_port) == (rule.protocol, *ports)
            ]
            sources = [c for r in same for c in (*r.ipv4_sources, *r.ipv6_sources)]
            if public and sources and not any(_is_wide_public_cidr(c) for c in sources):
                report.results.append(
                    (
                        rule.source_address,
                        BLOCK,
                        f"port {ports[0]}-{ports[1]} was closed to the internet and is now open "
                        f"to {public[0]}",
                    )
                )


def judge_directions(old: Source, new: Source, old_dir: Path, new_dir: Path) -> DirectionReport:
    report = DirectionReport()
    _ignored_changes(old, new, report)
    _settings(old, new, report)
    _bucket_encryption(old, new, report)
    _opened_ports(old_dir, new_dir, report)
    return report
