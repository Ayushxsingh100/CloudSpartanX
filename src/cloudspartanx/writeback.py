"""Write a flat-folder Terraform patch back into the real module source files.

Reverses expanded names (``local.sec__var_vpc_id`` -> ``var.vpc_id``,
``aws_security_group.sec__app`` -> ``aws_security_group.app``) and refuses any patch
that escapes the module, uses an unknown value, creates a new resource inside a module,
modifies a newer rule type, or targets a downloaded module.
"""

from __future__ import annotations

import os
import re
import shutil
from dataclasses import dataclass
from pathlib import Path

from core.terraform_model.hcl.ast import Block, ScopeTraversal
from core.terraform_model.hcl.errors import HclLimitError, HclSyntaxError
from core.terraform_model.hcl.parser import parse_file

from cloudspartanx.expand import ExpandedFolder, _walk_ast
from cloudspartanx.source_copy import copy_source, source_dirs


class WritebackRefusedError(Exception):
    """Raised when a patch cannot be safely written back into module source."""


@dataclass(frozen=True)
class WritebackResult:
    dst_dir: Path
    changed_files: tuple[str, ...]
    affected_instances: int
    source_root: Path | None = None
    code_subdir: str = "."


def common_source_root(code_dir: Path, expanded: ExpandedFolder) -> Path:
    """B3: smallest folder holding code_dir and all of its local module directories."""
    paths = [Path(code_dir).resolve()]
    paths.extend(p.resolve() for p in expanded.local_module_dirs)
    if len(paths) == 1:
        return paths[0]
    return Path(os.path.commonpath([str(p) for p in paths])).resolve()


def _reverse_block(
    block_text: str,
    prefix: str,
    nested_modules: set[str],
) -> str:
    """Reverse expanded references and label prefix inside one HCL resource block."""
    try:
        body = parse_file(block_text, "patch.tf")
    except (HclSyntaxError, HclLimitError) as exc:
        raise WritebackRefusedError(f"cannot parse patch block: {exc}") from exc

    raw = block_text.encode("utf-8")
    edits: list[tuple[int, int, str]] = []

    for blk in body.items:
        if not isinstance(blk, Block):
            continue
        for node in _walk_ast(blk.body):
            if isinstance(node, Block) and node.type == "dynamic":
                raise WritebackRefusedError("dynamic blocks are not supported in module writeback")
            if not isinstance(node, ScopeTraversal) or not node.steps:
                continue
            first = getattr(node.steps[0], "name", None)
            if first is None:
                continue
            if first.startswith("unknown__"):
                raise WritebackRefusedError("patch uses an unknown value")
            start = node.range.start_byte
            end = node.steps[0].range.end_byte

            if node.root == "local":
                nested = re.fullmatch(re.escape(prefix) + r"(.+?)__out_(.+)", first)
                if nested and nested.group(1) in nested_modules:
                    edits.append((start, end, f"module.{nested.group(1)}.{nested.group(2)}"))
                    continue
                if not prefix:
                    continue
                if first.startswith(prefix + "var_"):
                    edits.append((start, end, "var." + first[len(prefix) + 4 :]))
                    continue
                if first.startswith(prefix + "loc_"):
                    edits.append((start, end, "local." + first[len(prefix) + 4 :]))
                    continue
                raise WritebackRefusedError(f"reference leaves the module: local.{first}")

            if node.root in ("each", "count", "path", "self", "terraform"):
                continue
            if node.root in ("var", "data"):
                if prefix:
                    raise WritebackRefusedError(f"reference leaves the module: {node.root}.{first}")
                continue
            if prefix:
                if not first.startswith(prefix) or "__" in first[len(prefix) :]:
                    raise WritebackRefusedError(f"reference leaves the module: {node.root}.{first}")
                edits.append((start, end, f"{node.root}.{first[len(prefix):]}"))

        if prefix and len(blk.labels) == 2:
            lbl = blk.labels[1]
            if not lbl.value.startswith(prefix):
                raise WritebackRefusedError(f"resource label {lbl.value!r} is outside module")
            edits.append(
                (lbl.range.start_byte, lbl.range.end_byte, f'"{lbl.value.removeprefix(prefix)}"')
            )

    for start, end, repl in sorted(edits, reverse=True):
        raw = raw[:start] + repl.encode("utf-8") + raw[end:]
    return raw.decode("utf-8")


def _extract_patch_blocks(patch_text: str) -> dict[str, str]:
    if not patch_text.strip():
        return {}
    try:
        body = parse_file(patch_text, "patch.tf")
    except (HclSyntaxError, HclLimitError) as exc:
        raise WritebackRefusedError(f"cannot parse patch: {exc}") from exc
    raw = patch_text.encode("utf-8")
    blocks: dict[str, str] = {}
    for item in body.items:
        if isinstance(item, Block) and item.type == "resource" and len(item.labels) == 2:
            addr = f"{item.labels[0].value}.{item.labels[1].value}"
            blocks[addr] = raw[item.range.start_byte : item.range.end_byte].decode("utf-8")
    return blocks


def _nested_module_names(expanded: ExpandedFolder, prefix: str) -> set[str]:
    names: set[str] = set()
    pattern = re.compile(re.escape(prefix) + r"([^_][^.]*?)__out_")
    for plain in expanded.address_map:
        if not plain.startswith("local."):
            continue
        m = pattern.fullmatch(plain[len("local.") :])
        if m:
            names.add(m.group(1))
    return names


def apply_patch_to_source(
    src_root: Path,
    dst_dir: Path,
    expanded: ExpandedFolder,
    patch_text: str,
    changed_plain_addresses: list[str],
) -> WritebackResult:
    """Copy common source root to ``dst_dir`` and apply a flat-folder patch to real files."""
    code_root = Path(src_root).resolve()
    src = common_source_root(code_root, expanded)
    code_subdir = code_root.relative_to(src).as_posix() if code_root != src else "."
    dst = Path(dst_dir)
    if dst.exists():
        shutil.rmtree(dst)
    copy_source(src, dst, code_subdir, source_dirs(src, code_root))

    blocks = _extract_patch_blocks(patch_text)
    edits_by_file: dict[str, list[tuple[str, str, str]]] = {}
    touched_files: set[str] = set()

    for plain_addr in changed_plain_addresses:
        if plain_addr not in expanded.address_map:
            raise WritebackRefusedError(
                f"creating new resource inside a module is not supported: {plain_addr}"
            )
        info = expanded.address_map[plain_addr]
        if info.is_downloaded or "/.terraform/" in info.file.replace("\\", "/"):
            raise WritebackRefusedError(
                "the fix belongs in the module call or in the module's own repository"
            )
        plain_type, plain_name = plain_addr.split(".", 1)
        orig_parts = info.real_address.rsplit(".", 2)
        orig_type, orig_name = orig_parts[-2], orig_parts[-1]

        if plain_addr in blocks and orig_type != plain_type:
            raise WritebackRefusedError(
                f"only deletion is allowed for newer rule type {orig_type}.{orig_name}"
            )

        prefix = (
            plain_name[: len(plain_name) - len(orig_name)]
            if orig_type == plain_type and plain_name.endswith(orig_name)
            else ""
        )
        nested = _nested_module_names(expanded, prefix) if prefix else set()
        new_text = (
            _reverse_block(blocks[plain_addr], prefix, nested) if plain_addr in blocks else ""
        )

        rel_file = Path(info.file).resolve().relative_to(src).as_posix()
        touched_files.add(rel_file)
        edits_by_file.setdefault(rel_file, []).append((orig_type, orig_name, new_text))

    for rel_file, file_edits in edits_by_file.items():
        target = dst / rel_file
        raw = target.read_bytes().replace(b"\r\n", b"\n")
        body = parse_file(raw.decode("utf-8"), rel_file)

        spans: list[tuple[int, int, bytes]] = []
        for orig_type, orig_name, replacement in file_edits:
            matched_block = next(
                (
                    b
                    for b in body.items
                    if isinstance(b, Block)
                    and b.type == "resource"
                    and [lbl.value for lbl in b.labels] == [orig_type, orig_name]
                ),
                None,
            )
            if matched_block is None:
                raise WritebackRefusedError(
                    f"resource {orig_type}.{orig_name} not found in {rel_file}"
                )
            spans.append(
                (
                    matched_block.range.start_byte,
                    matched_block.range.end_byte,
                    replacement.encode("utf-8"),
                )
            )

        for start, end, repl_bytes in sorted(spans, key=lambda s: -s[0]):
            raw = raw[:start] + repl_bytes + raw[end:]
        target.write_bytes(raw)

    # Count how many module instances use any of the touched files
    affected_prefixes: set[str] = set()
    touched_abs = {(src / rel).resolve() for rel in touched_files}
    for info in expanded.address_map.values():
        if Path(info.file).resolve() in touched_abs and info.real_address.startswith("module."):
            mod_part = info.real_address.rsplit(".", 2)[0]
            affected_prefixes.add(mod_part)

    return WritebackResult(
        dst_dir=dst,
        changed_files=tuple(sorted(touched_files)),
        affected_instances=max(1, len(affected_prefixes)),
        source_root=src,
        code_subdir=code_subdir,
    )
