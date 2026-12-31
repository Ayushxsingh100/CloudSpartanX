"""What the engine is shown of two resources it has no type for (Phase 16).

The change detection of the checker always reads the real code. Only the security verdict of a
folder without a server and database pair is asked on this view:

- ``aws_default_security_group`` is a security group with exactly the rules written in it.
- ``aws_vpc_security_group_rules_exclusive`` only takes rules away. Without it the engine judges
  every rule in the code, which is never less than what AWS will have. It is left out only when
  the change did not touch it.
"""

from __future__ import annotations

import re
import shutil
from pathlib import Path
from typing import Final

from core.terraform_model.hcl.ast import Block
from core.terraform_model.hcl.errors import HclLimitError, HclSyntaxError
from core.terraform_model.hcl.parser import parse_file

EXCLUSIVE: Final = "aws_vpc_security_group_rules_exclusive"
DEFAULT_GROUP: Final = "aws_default_security_group"
PREFIX: Final = "csxdefault_"
_REFERENCE: Final = re.compile(rf"\b{DEFAULT_GROUP}\.([A-Za-z_])")


def _read(folder: Path) -> dict[str, bytes]:
    return {p.name: p.read_bytes().replace(b"\r\n", b"\n") for p in sorted(folder.glob("*.tf"))}


def _resources(name: str, data: bytes, kind: str) -> list[Block]:
    body = parse_file(data.decode("utf-8"), name)
    return [
        b
        for b in body.items
        if isinstance(b, Block)
        and b.type == "resource"
        and len(b.labels) == 2
        and b.labels[0].value == kind
    ]


def _exclusive(files: dict[str, bytes]) -> list[bytes]:
    return sorted(
        b" ".join(data[b.range.start_byte : b.range.end_byte].split())
        for name, data in files.items()
        for b in _resources(name, data, EXCLUSIVE)
    )


def _write(files: dict[str, bytes], source: Path, target: Path, hide: bool) -> None:
    shutil.copytree(source, target, ignore=shutil.ignore_patterns(".git", ".terraform"))
    for name, data in files.items():
        edits: list[tuple[int, int, bytes]] = []
        if hide:
            edits += [
                (b.range.start_byte, b.range.end_byte, b"")
                for b in _resources(name, data, EXCLUSIVE)
            ]
        for block in _resources(name, data, DEFAULT_GROUP):
            kind, label = block.labels
            head = f'"aws_security_group" "{PREFIX}{label.value}"'.encode()
            edits.append((kind.range.start_byte, label.range.end_byte, head))
        for start, end, text in sorted(edits, reverse=True):
            data = data[:start] + text + data[end:]
        out = _REFERENCE.sub(rf"aws_security_group.{PREFIX}\1", data.decode("utf-8"))
        (target / name).write_text(out, encoding="utf-8", newline="\n")


def engine_view(old_dir: Path, new_dir: Path, work: Path) -> tuple[Path, Path]:
    """The two folders for the engine. The real ones, when there is nothing to show differently."""
    try:
        old, new = _read(old_dir), _read(new_dir)
        kinds = (EXCLUSIVE.encode(), DEFAULT_GROUP.encode())
        if not any(kind in data for data in (*old.values(), *new.values()) for kind in kinds):
            return old_dir, new_dir
        hide = _exclusive(old) == _exclusive(new)
        _write(old, old_dir, work / "old", hide)
        _write(new, new_dir, work / "new", hide)
    except (OSError, UnicodeDecodeError, HclSyntaxError, HclLimitError):
        return old_dir, new_dir
    return work / "old", work / "new"


def real_names(text: str) -> str:
    """The names of the code again, in a text the engine wrote."""
    return text.replace(f"aws_security_group.{PREFIX}", f"{DEFAULT_GROUP}.")
