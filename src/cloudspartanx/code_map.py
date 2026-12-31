"""Where each resource is written in the Terraform code, also inside local modules (Phase 16).

Reads ``.tf`` files only. Nothing is run. A module whose code is not in the repository is
remembered as not readable, so nothing below it is ever called "not in the code".
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from core.terraform_model.config import ParseStatus, load_configuration
from core.terraform_model.hcl.ast import Attribute, Block, Literal

from cloudspartanx.expand import _find_boundary_root, _is_within

_INDEX_RE = re.compile(r'\[(?:"(?:[^"\\]|\\.)*"|\d+)\]')
_SKIP_DIRS = frozenset({".git", ".terraform", "node_modules"})
_MODULE_WORD_RE = re.compile(r'\bmodule\s+"?[A-Za-z0-9_-]+"?\s*\{')


def plain_address(address: str) -> str:
    """The address as written in the code: without ``[0]`` or ``["name"]``."""
    return _INDEX_RE.sub("", address)


def attribute(block: Block, name: str) -> Attribute | None:
    for item in block.body.items:
        if isinstance(item, Attribute) and item.name == name:
            return item
    return None


@dataclass(frozen=True)
class Place:
    path: Path
    block: Block


@dataclass(frozen=True)
class ModuleCall:
    place: Place
    folder: Path  # the folder the block calls


@dataclass
class CodeMap:
    code: Path
    resources: dict[str, Place] = field(default_factory=dict)  # module.a.aws_x.y
    calls: dict[str, ModuleCall] = field(default_factory=dict)  # "module.a."
    unreadable: set[str] = field(default_factory=set)  # prefixes: "" or "module.a."

    def file_of(self, place: Place) -> str:
        return Path(os.path.relpath(place.path, self.code)).as_posix()

    def find(self, address: str) -> tuple[str, str]:
        """``("in_code", "main.tf:3")``, ``("not in the code", "")`` or ``("not_checked", why)``."""
        plain = plain_address(address)
        if place := self.resources.get(plain):
            return "in_code", f"{self.file_of(place)}:{place.block.range.start_line}"
        for prefix in sorted(self.unreadable):
            if plain.startswith(prefix):
                where = prefix.rstrip(".") or "this folder"
                return "not_checked", f"the code of {where} cannot be read"
        return "not in the code", ""


def read_code(code_dir: Path) -> CodeMap:
    code = Path(code_dir).resolve()
    root = _find_boundary_root(code)
    found = CodeMap(code)
    queue: list[tuple[str, Path, tuple[Path, ...]]] = [("", code, (code,))]
    while queue:
        prefix, folder, chain = queue.pop(0)
        outcome = load_configuration(folder)
        if outcome.status != ParseStatus.OK or outcome.configuration is None:
            found.unreadable.add(prefix)
            continue
        for name, body in sorted(outcome.configuration.bodies.items()):
            for item in body.items:
                if not isinstance(item, Block):
                    continue
                labels = [label.value for label in item.labels]
                if item.type == "resource" and len(labels) == 2:
                    found.resources[prefix + ".".join(labels)] = Place(folder / name, item)
                elif item.type == "module" and len(labels) == 1:
                    inner = f"{prefix}module.{labels[0]}."
                    child = _local_folder(folder, item, root)
                    if child is None or child in chain:
                        found.unreadable.add(inner)
                        continue
                    found.calls[inner] = ModuleCall(Place(folder / name, item), child)
                    queue.append((inner, child, (*chain, child)))
    return found


def _local_folder(folder: Path, block: Block, root: Path) -> Path | None:
    source = attribute(block, "source")
    if source is None or not isinstance(source.expr, Literal):
        return None
    text = source.expr.value
    if not isinstance(text, str) or not text.startswith(("./", "../")):
        return None
    child = (folder / text).resolve()
    return child if child.is_dir() and _is_within(child, root) else None


def module_users(code_dir: Path, target: Path) -> int | None:
    """How many module blocks in the whole repository call ``target``. None: cannot be known."""
    root = _find_boundary_root(Path(code_dir).resolve())
    users = 0
    for here, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        names = [f for f in files if f.endswith(".tf")]
        if not names:
            continue
        folder = Path(here)
        outcome = load_configuration(folder)
        if outcome.status != ParseStatus.OK or outcome.configuration is None:
            text = "".join((folder / n).read_text("utf-8", errors="ignore") for n in names)
            if _MODULE_WORD_RE.search(text):
                return None
            continue
        for body in outcome.configuration.bodies.values():
            for item in body.items:
                if isinstance(item, Block) and item.type == "module":
                    users += _local_folder(folder, item, root) == target.resolve()
    return users
