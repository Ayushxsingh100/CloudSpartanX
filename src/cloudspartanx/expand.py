"""Expand Terraform modules and newer security group rule types into a plain folder.

The frozen DAIL engine cannot read ``module`` blocks or the newer
``aws_vpc_security_group_ingress_rule`` / ``aws_vpc_security_group_egress_rule``
resources. This module turns a Terraform directory into:

- a flat (plain) directory with no modules and only ``aws_security_group_rule``;
- a mapping from every plain address to its real Terraform address, file, and line;
- ``opaque`` entries for modules that could not be expanded (their outputs become unknown);
- ``notes`` for ``provider``/``terraform``/``moved``/other blocks inside modules and
  ``providers``/``version`` arguments on module calls, so nothing disappears silently;
- ``extra_files`` for non-``.tf``, non-``.md`` files inside local module folders.

Module code is only read, never executed. Local sources (``./`` and ``../``) are
refused if they escape the repository root (or code parent folder when outside git)
or traverse a symbolic link.
"""

from __future__ import annotations

import contextlib
import dataclasses
import json
import re
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from core.terraform_model.hcl.ast import (
    Attribute,
    Block,
    IndexStep,
    Literal,
    ScopeTraversal,
    Splat,
)
from core.terraform_model.hcl.errors import HclLimitError, HclSyntaxError
from core.terraform_model.hcl.parser import parse_file
from core.terraform_model.normalization import normalize_directory

_NOW: Final = datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)
_MAX_DEPTH: Final = 8
_MAX_PASSES: Final = 30
_META_ARGS: Final = frozenset({"source", "version", "count", "for_each", "providers", "depends_on"})
NEW_RULE_TYPES: Final[dict[str, str]] = {
    "aws_vpc_security_group_ingress_rule": "ingress",
    "aws_vpc_security_group_egress_rule": "egress",
}
_NEW_RULE_ALLOWED_ARGS: Final = frozenset(
    {
        "security_group_id",
        "ip_protocol",
        "from_port",
        "to_port",
        "cidr_ipv4",
        "cidr_ipv6",
        "referenced_security_group_id",
        "prefix_list_id",
        "tags",
        "description",
    }
)


class ExpandError(Exception):
    """Raised on hard expansion errors such as name collisions."""


@dataclass(frozen=True)
class AddressInfo:
    real_address: str
    file: str  # absolute path string to real source file
    line: int
    rel_file: str  # path relative to root when possible
    is_downloaded: bool = False
    plain_type: str = ""
    orig_type: str = ""


@dataclass
class ExpandedFolder:
    root_dir: Path
    flat_dir: Path | None
    has_transforms: bool = False
    address_map: dict[str, AddressInfo] = field(default_factory=dict)
    opaque: dict[str, str] = field(default_factory=dict)
    notes: dict[str, str] = field(default_factory=dict)
    extra_files: dict[str, bytes] = field(default_factory=dict)
    unsupported_rule_args: list[str] = field(default_factory=list)
    module_versions: dict[str, str] = field(default_factory=dict)
    local_module_dirs: set[Path] = field(default_factory=set)

    @property
    def effective_dir(self) -> Path:
        return self.flat_dir if self.has_transforms and self.flat_dir is not None else self.root_dir

    def real_address(self, plain_addr: str) -> str:
        info = self.address_map.get(plain_addr)
        if info is not None:
            return info.real_address
        base = plain_addr.split("[", 1)[0]
        if base in self.address_map:
            suffix = plain_addr[len(base) :]
            return self.address_map[base].real_address + suffix
        return plain_addr

    def replace_addresses_in_text(self, text: str) -> str:
        """Replace plain expanded addresses in user-facing text with real addresses."""
        if not self.has_transforms or not self.address_map or not text:
            return text
        out = text
        for plain in sorted(self.address_map, key=len, reverse=True):
            if plain.startswith("local."):
                continue
            real = self.address_map[plain].real_address
            if plain != real and plain in out:
                out = out.replace(plain, real)
        return out


def _walk_ast(node: Any) -> Iterator[Any]:
    stack = [node]
    while stack:
        cur = stack.pop()
        yield cur
        if dataclasses.is_dataclass(cur) and not isinstance(cur, type):
            for f in dataclasses.fields(cur):
                if not f.name.endswith("range"):
                    stack.append(getattr(cur, f.name))
        elif isinstance(cur, tuple):
            stack.extend(cur)


def _literal_value(expr: Any) -> Any:
    return expr.value if isinstance(expr, Literal) else None


def _key_tag(key: Any) -> str:
    if key is None:
        return ""
    return "_" + re.sub(r"\W", lambda m: f"_{ord(m.group(0)):x}_", str(key))


def _display_module_prefix(display_path: tuple[str, ...]) -> str:
    return "".join(f"module.{segment}." for segment in display_path)


def _format_instance_segment(name: str, key: Any) -> str:
    if key is None:
        return name
    if isinstance(key, int):
        return f"{name}[{key}]"
    return f'{name}["{key}"]'


# Written at the top of our own copies, which have no .git folder.
SOURCE_ROOT_MARKER: Final = ".cloudspartanx-root"


def _find_boundary_root(code_dir: Path) -> Path:
    """Return the enclosing git repository root, or code_dir.parent if not in a git repo."""
    resolved = code_dir.resolve()
    for candidate in (resolved, *resolved.parents):
        if (candidate / ".git").exists() or (candidate / SOURCE_ROOT_MARKER).is_file():
            return candidate
    return resolved.parent


def _has_symlink_between(base: Path, target: Path) -> bool:
    """True if target or any path component between base and target is a symbolic link."""
    try:
        rel = target.relative_to(base)
    except ValueError:
        return False
    cur = base
    if cur.is_symlink():
        return True
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


def _is_within(path: Path, ancestor: Path) -> bool:
    try:
        path.resolve().relative_to(ancestor.resolve())
        return True
    except ValueError:
        return False


def _safe_rel_file(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def folder_has_modules_or_new_rules(folder: Path) -> bool:
    """Fast check: True if top-level .tf files contain any module block or newer SG rule type."""
    root = Path(folder)
    if not root.is_dir():
        return False
    for tf in sorted(root.glob("*.tf")):
        if not tf.is_file():
            continue
        try:
            text = tf.read_text(encoding="utf-8")
        except OSError:
            continue
        if "aws_vpc_security_group_ingress_rule" in text:
            return True
        if "aws_vpc_security_group_egress_rule" in text:
            return True
        try:
            body = parse_file(text, tf.name)
        except (HclSyntaxError, HclLimitError):
            continue
        for item in body.items:
            if isinstance(item, Block) and item.type == "module":
                return True
    return False


class _Flattener:
    def __init__(
        self,
        root: Path,
        keys: dict[str, list[Any] | None] | None = None,
        known_opaque: dict[str, str] | None = None,
    ) -> None:
        self.root = root.resolve()
        self.boundary = _find_boundary_root(self.root)
        self.keys: dict[str, list[Any] | None] = dict(keys or {})
        self.known_opaque: dict[str, str] = dict(known_opaque or {})
        self.probe: dict[str, tuple[str, Any, str]] = {}
        self.probe_src: dict[str, str] = {}
        self.unjudged: set[str] = set()  # outbound rule sets of unknown size
        self.opaque: dict[str, str] = {}
        self.notes: dict[str, str] = {}
        self.extra_files: dict[str, bytes] = {}
        self.unsupported_rule_args: list[str] = []
        self.module_versions: dict[str, str] = {}
        self.local_module_dirs: set[Path] = set()
        self.out: dict[str, list[str]] = {}
        self.address_map: dict[str, AddressInfo] = {}
        self.names: set[str] = set()
        self.unknowns: set[str] = set()

        self.modules_root = (self.root / ".terraform" / "modules").resolve()
        mj = self.modules_root / "modules.json"
        self.installed: dict[str, dict[str, Any]] = {}
        if mj.is_file() and not mj.is_symlink():
            try:
                doc = json.loads(mj.read_text(encoding="utf-8"))
                for entry in doc.get("Modules", []):
                    if isinstance(entry, dict) and isinstance(entry.get("Key"), str):
                        self.installed[entry["Key"]] = entry
            except (json.JSONDecodeError, OSError):
                pass

    def run(self) -> _Flattener:
        self._module(
            d=self.root,
            path=(),
            display_path=(),
            key_path=(),
            args=None,
            stack=[],
            is_downloaded=False,
        )
        return self

    def _unknown_ref(self, name: str) -> str:
        safe = re.sub(r"[^A-Za-z0-9_]", "_", name)
        if safe not in self.unknowns:
            self.unknowns.add(safe)
            self.out.setdefault("_unknown", []).append(
                f'variable "unknown__{safe}" {{\n  type = any\n}}'
            )
        return f"var.unknown__{safe}"

    def _collect_extra_files(self, d: Path, display_prefix: str) -> None:
        """A3: compare all non-.tf, non-.md files in the module folder and its subfolders."""
        for p in sorted(d.rglob("*")):
            if ".terraform" in p.parts:
                continue
            if not p.is_file() or p.is_symlink():
                continue
            if p.name.lower().endswith((".tf", ".md")):
                continue
            rel = f"{display_prefix}{p.relative_to(d).as_posix()}"
            with contextlib.suppress(OSError):
                self.extra_files[rel] = p.read_bytes()

    def _module(
        self,
        *,
        d: Path,
        path: tuple[str, ...],
        display_path: tuple[str, ...],
        key_path: tuple[str, ...],
        args: dict[str, str] | None,
        stack: list[Path],
        is_downloaded: bool,
    ) -> None:
        if d in stack:
            raise ExpandError("module cycle detected")
        if len(stack) > _MAX_DEPTH:
            raise ExpandError(f"module nesting exceeds {_MAX_DEPTH} levels")

        pre = "".join(f"{p}__" for p in path)
        mp = _display_module_prefix(display_path)

        if any(d.glob("*.tf.json")):
            raise ExpandError(f".tf.json files are not supported in {mp or 'root'}")

        files: dict[str, bytes] = {}
        for p in sorted(d.glob("*.tf")):
            if p.is_symlink():
                raise ExpandError(f"symbolic link not allowed: {p.name}")
            if p.is_file():
                try:
                    files[p.name] = p.read_bytes().replace(b"\r\n", b"\n")
                except OSError as exc:
                    raise ExpandError(f"cannot read {p.name}: {exc}") from exc

        if not files:
            raise ExpandError(f"no .tf files in module {mp or 'root'}")

        if path and not is_downloaded:
            self.local_module_dirs.add(d.resolve())
            self._collect_extra_files(d, mp)

        bodies: dict[str, Any] = {}
        for n, raw in files.items():
            try:
                bodies[n] = parse_file(raw.decode("utf-8"), n)
            except (UnicodeDecodeError, HclSyntaxError, HclLimitError) as exc:
                raise ExpandError(f"cannot parse {n}: {exc}") from exc

        blocks = [(n, b) for n, body in bodies.items() for b in body.items if isinstance(b, Block)]
        res_set = {
            (b.labels[0].value, b.labels[1].value)
            for _, b in blocks
            if b.type == "resource" and len(b.labels) == 2
        }
        # Newer rule types with several instances, and whether they are numbered or named.
        many_rules = {
            (b.labels[0].value, b.labels[1].value): a.name
            for _, b in blocks
            if b.type == "resource" and len(b.labels) == 2 and b.labels[0].value in NEW_RULE_TYPES
            for a in b.body.items
            if isinstance(a, Attribute) and a.name in ("count", "for_each")
        }
        data_set = {
            (b.labels[0].value, b.labels[1].value)
            for _, b in blocks
            if b.type == "data" and len(b.labels) == 2
        }
        mods = {
            b.labels[0].value: (n, b)
            for n, b in blocks
            if b.type == "module" and len(b.labels) == 1
        }

        rep: dict[str, list[Any] | None] = {}
        for m, (n, b) in mods.items():
            q = pre + m
            meta = [
                a
                for a in b.body.items
                if isinstance(a, Attribute) and a.name in ("count", "for_each")
            ]
            if not meta:
                rep[m] = [None]
            else:
                rep[m] = self.keys.get(q)
                if rep[m] is None:
                    self.probe[q] = (meta[0].name, meta[0].expr, n)

        def collect_edits(
            node: Any, _n: str, inst_repl: dict[tuple[str, str], str] | None = None
        ) -> list[tuple[int, int, bytes, int]]:
            es: list[tuple[int, int, bytes, int]] = []
            for t in _walk_ast(node):
                if (
                    isinstance(t, Attribute)
                    and t.name == "depends_on"
                    and any(
                        isinstance(x, ScopeTraversal) and x.root == "module"
                        for x in _walk_ast(t.expr)
                    )
                ):
                    es.append((t.expr.range.start_byte, t.expr.range.end_byte, b"[]", 9))
                    continue
                if (
                    isinstance(t, Splat)
                    and isinstance(t.source, ScopeTraversal)
                    and t.source.root == "module"
                    and t.source.steps
                ):
                    m0 = t.source.steps[0].name
                    ks = rep.get(m0)
                    f0 = getattr(t.steps[0], "name", None) if t.steps else None
                    if (
                        ks is not None
                        and f0
                        and len(t.steps) == 1
                        and not any(
                            _display_module_prefix(
                                (*display_path, _format_instance_segment(m0, k))
                            ).rstrip(".")
                            in self.known_opaque
                            for k in ks
                        )
                    ):
                        expr = (
                            "["
                            + ", ".join(f"local.{pre}{m0}{_key_tag(k)}__out_{f0}" for k in ks)
                            + "]"
                        )
                    else:
                        expr = self._unknown_ref(f"{pre}ref")
                    es.append((t.range.start_byte, t.range.end_byte, expr.encode("utf-8"), 9))
                    continue
                if inst_repl is not None and isinstance(t, ScopeTraversal) and t.steps:
                    first_name = getattr(t.steps[0], "name", None)
                    if first_name is not None and (t.root, first_name) in inst_repl:
                        es.append(
                            (
                                t.range.start_byte,
                                t.steps[0].range.end_byte,
                                inst_repl[(t.root, first_name)].encode("utf-8"),
                                9,
                            )
                        )
                        continue
                if not isinstance(t, ScopeTraversal):
                    continue
                nm = [getattr(x, "name", None) for x in t.steps]
                a = t.range.start_byte

                def upto(k: int, steps: Any = t.steps) -> int:
                    return steps[k].range.end_byte

                if t.root == "module":
                    k_val: Any = None
                    j = 1
                    if len(t.steps) > 1 and isinstance(t.steps[1], IndexStep):
                        k_val = _literal_value(t.steps[1].key)
                        j = 2
                    m_name = nm[0] if nm else None
                    ks = rep.get(m_name) if m_name else None
                    disp_inst = (
                        _display_module_prefix(
                            (*display_path, _format_instance_segment(m_name, k_val))
                        ).rstrip(".")
                        if m_name
                        else ""
                    )
                    if (
                        ks is None
                        or k_val not in ks
                        or len(nm) <= j
                        or nm[j] is None
                        or disp_inst in self.known_opaque
                    ):
                        es.append(
                            (a, t.range.end_byte, self._unknown_ref(f"{pre}ref").encode("utf-8"), 0)
                        )
                    else:
                        es.append(
                            (
                                a,
                                upto(j),
                                f"local.{pre}{m_name}{_key_tag(k_val)}__out_{nm[j]}".encode(),
                                0,
                            )
                        )
                elif path and t.root == "var" and nm and nm[0]:
                    es.append((a, upto(0), f"local.{pre}var_{nm[0]}".encode(), 0))
                elif path and t.root == "local" and nm and nm[0]:
                    es.append((a, upto(0), f"local.{pre}loc_{nm[0]}".encode(), 0))
                elif path and t.root == "data" and len(nm) > 1 and (nm[0], nm[1]) in data_set:
                    es.append((a, upto(1), f"data.{nm[0]}.{pre}{nm[1]}".encode(), 0))
                elif nm and (t.root, nm[0]) in res_set:
                    kind = many_rules.get((t.root, nm[0]))
                    if kind:
                        # The whole set of rules: name the instances that there really are.
                        es.append((a, upto(0), rule_collection(t.root, nm[0], kind).encode(), 0))
                    elif t.root in NEW_RULE_TYPES:
                        di = NEW_RULE_TYPES[t.root]
                        es.append(
                            (
                                a,
                                upto(0),
                                f"aws_security_group_rule.{pre}{nm[0]}__new{di}".encode(),
                                0,
                            )
                        )
                    elif path:
                        es.append((a, upto(0), f"{t.root}.{pre}{nm[0]}".encode(), 0))
            return es

        def rule_collection(rtype: str, rname: str, kind: str) -> str:
            di = NEW_RULE_TYPES[rtype]
            keys = self.keys.get(f"rule_{di}_{pre}{rname}")
            if keys is None:  # not worked out yet, or not to be known
                return self._unknown_ref(f"{pre}rules")
            names = [f"aws_security_group_rule.{pre}{rname}{_key_tag(k)}__new{di}" for k in keys]
            if kind == "count":
                return "[" + ", ".join(names) + "]"
            pairs = zip(keys, names, strict=True)
            return "{" + ", ".join(f"{json.dumps(str(k))} = {n}" for k, n in pairs) + "}"

        def render_src(
            node: Any,
            n: str,
            extra: tuple[tuple[int, int, bytes, int], ...] = (),
            inst_repl: dict[tuple[str, str], str] | None = None,
        ) -> str:
            r = node.range
            raw = files[n]
            es = collect_edits(node, n, inst_repl) + list(extra)
            big = [e for e in es if e[3]]
            filtered = big + [
                e for e in es if not e[3] and not any(g[0] <= e[0] < g[1] for g in big)
            ]
            chunk = raw[r.start_byte : r.end_byte]
            for x, y, repl, _ in sorted(filtered, reverse=True):
                chunk = chunk[: x - r.start_byte] + repl + chunk[y - r.start_byte :]
            return chunk.decode("utf-8")

        for q, (_, expr, n) in self.probe.items():
            if q not in self.probe_src:
                self.probe_src[q] = render_src(expr, n)

        def emit(
            plain_name: str,
            text: str,
            n: str,
            line: int,
            real_addr: str,
            *,
            plain_type: str = "",
            orig_type: str = "",
        ) -> None:
            if plain_name in self.names:
                raise ExpandError(f"plain name collision: {plain_name}")
            self.names.add(plain_name)
            file_path = d / n
            self.address_map[plain_name] = AddressInfo(
                real_address=real_addr,
                file=str(file_path),
                line=line,
                rel_file=_safe_rel_file(file_path, self.root),
                is_downloaded=is_downloaded,
                plain_type=plain_type,
                orig_type=orig_type,
            )
            bucket = (pre or "") + n.removesuffix(".tf")
            self.out.setdefault(bucket, []).append(text)

        for n, b in blocks:
            if b.type == "resource" and len(b.labels) == 2:
                rtype, rname = b.labels[0].value, b.labels[1].value
                if rtype in NEW_RULE_TYPES:
                    di = NEW_RULE_TYPES[rtype]
                    rattrs = {a.name: a for a in b.body.items if isinstance(a, Attribute)}
                    real_base = f"{mp}{rtype}.{rname}"
                    if "count" in rattrs or "for_each" in rattrs:
                        kind = "count" if "count" in rattrs else "for_each"
                        # Ingress and egress rules often share a name: keep their keys apart.
                        pkey = f"rule_{di}_{pre}{rname}"
                        self.probe[pkey] = (kind, rattrs[kind].expr, n)
                        self.probe_src[pkey] = render_src(rattrs[kind].expr, n)
                        if pkey not in self.keys:
                            continue
                        resolved_keys = self.keys[pkey]
                        if resolved_keys is None:
                            if di == "egress":
                                # No rule judges outbound traffic, also not for one plain rule,
                                # so their unknown number cannot hide a failure.
                                self.unjudged.add(pkey)
                                continue
                            self.opaque[real_base] = (
                                "newer security group rule has unknown count/for_each"
                            )
                            continue
                        for key in resolved_keys:
                            seg = _key_tag(key)
                            disp_seg = _format_instance_segment(rname, key)
                            plain_addr = f"aws_security_group_rule.{pre}{rname}{seg}__new{di}"
                            real_addr = f"{mp}{rtype}.{disp_seg}"
                            if kind == "count":
                                inst_repl = {("count", "index"): str(key)}
                            else:
                                fe_src = render_src(rattrs["for_each"].expr, n)
                                inst_repl = {
                                    ("each", "key"): json.dumps(key),
                                    ("each", "value"): f"({fe_src})[{json.dumps(key)}]",
                                }
                            text = self._render_new_rule(
                                b,
                                n,
                                pre,
                                f"{rname}{seg}",
                                di,
                                real_addr,
                                render_src,
                                inst_repl=inst_repl,
                            )
                            emit(
                                plain_addr,
                                text,
                                n,
                                b.range.start_line,
                                real_addr,
                                plain_type="aws_security_group_rule",
                                orig_type=rtype,
                            )
                        continue
                    plain_addr = f"aws_security_group_rule.{pre}{rname}__new{di}"
                    text = self._render_new_rule(b, n, pre, rname, di, real_base, render_src)
                    emit(
                        plain_addr,
                        text,
                        n,
                        b.range.start_line,
                        real_base,
                        plain_type="aws_security_group_rule",
                        orig_type=rtype,
                    )
                    continue
                lbl = b.labels[1].range
                plain_addr = f"{rtype}.{pre}{rname}"
                text = (
                    render_src(
                        b, n, ((lbl.start_byte, lbl.end_byte, f'"{pre}{rname}"'.encode(), 9),)
                    )
                    if path
                    else render_src(b, n)
                )
                emit(
                    plain_addr,
                    text,
                    n,
                    b.range.start_line,
                    f"{mp}{rtype}.{rname}",
                    plain_type=rtype,
                    orig_type=rtype,
                )
            elif b.type == "data" and len(b.labels) == 2:
                dtype, dname = b.labels[0].value, b.labels[1].value
                lbl = b.labels[1].range
                emit(
                    f"data.{dtype}.{pre}{dname}",
                    render_src(
                        b, n, ((lbl.start_byte, lbl.end_byte, f'"{pre}{dname}"'.encode(), 9),)
                    ),
                    n,
                    b.range.start_line,
                    f"{mp}data.{dtype}.{dname}",
                )
            elif b.type == "locals":
                for a in b.body.items:
                    if not isinstance(a, Attribute):
                        continue
                    lname = f"{pre}loc_{a.name}" if path else a.name
                    emit(
                        f"local.{lname}",
                        f"locals {{\n  {lname} = {render_src(a.expr, n)}\n}}",
                        n,
                        a.range.start_line,
                        f"{mp}local.{a.name}",
                    )
            elif b.type == "variable" and path and len(b.labels) == 1:
                vname = b.labels[0].value
                attrs = {a.name: a for a in b.body.items if isinstance(a, Attribute)}
                ty = (
                    files[n][
                        attrs["type"].expr.range.start_byte : attrs["type"].expr.range.end_byte
                    ].decode("utf-8")
                    if "type" in attrs
                    else "any"
                )
                dflt = render_src(attrs["default"].expr, n) if "default" in attrs else None
                expr = args.get(vname) if args is not None and vname in args else dflt
                nullable_false = (
                    "nullable" in attrs and _literal_value(attrs["nullable"].expr) is False
                )
                if expr is None:
                    raise ExpandError(f"{mp}var.{vname} has no value")
                if "optional(" in ty and args is not None and vname in args:
                    expr = self._unknown_ref(f"{pre}{vname}")
                elif nullable_false and args is not None and vname in args and dflt is not None:
                    if args[vname].strip() == "null":
                        expr = dflt
                    else:
                        expr = f"({expr}) == null ? ({dflt}) : ({expr})"
                wrap = {"string": "tostring", "number": "tonumber", "bool": "tobool"}.get(
                    ty.strip()
                )
                final_expr = f"{wrap}({expr})" if wrap else expr
                emit(
                    f"local.{pre}var_{vname}",
                    f"locals {{\n  {pre}var_{vname} = {final_expr}\n}}",
                    n,
                    b.range.start_line,
                    f"{mp}var.{vname}",
                )
            elif b.type == "output" and path and len(b.labels) == 1:
                oname = b.labels[0].value
                val_attr = next(
                    (a for a in b.body.items if isinstance(a, Attribute) and a.name == "value"),
                    None,
                )
                if val_attr is not None:
                    emit(
                        f"local.{pre}out_{oname}",
                        f"locals {{\n  {pre}out_{oname} = {render_src(val_attr.expr, n)}\n}}",
                        n,
                        b.range.start_line,
                        f"{mp}output.{oname}",
                    )
            elif b.type == "module":
                continue
            elif path:
                # A5: key notes by block type, labels, and a counter (never line number)
                labels = " ".join(lbl.value for lbl in b.labels)
                base_key = f"{mp}{b.type}" + (f" {labels}" if labels else "")
                note_key = base_key
                counter = 2
                while note_key in self.notes:
                    note_key = f"{base_key}#{counter}"
                    counter += 1
                self.notes[note_key] = render_src(b, n)
            else:
                self.out.setdefault(n.removesuffix(".tf"), []).append(render_src(b, n))

        for m, (n, b) in mods.items():
            attrs = {a.name: a for a in b.body.items if isinstance(a, Attribute)}
            source_val = _literal_value(attrs["source"].expr) if "source" in attrs else None
            mod_real = f"{mp}module.{m}"
            for meta_k in ("providers", "version"):
                if meta_k in attrs:
                    ma = attrs[meta_k]
                    val_txt = files[n][ma.range.start_byte : ma.range.end_byte].decode("utf-8")
                    self.notes[f"{mod_real} {meta_k}"] = val_txt
                    if meta_k == "version":
                        self.module_versions[mod_real] = val_txt

            if rep[m] is None:
                if pre + m in self.keys:
                    self.opaque[mod_real] = "unknown count or for_each"
                continue

            for key in rep[m]:
                iname = m + _key_tag(key)
                disp_seg = _format_instance_segment(m, key)
                disp_inst = _display_module_prefix((*display_path, disp_seg)).rstrip(".")
                if disp_inst in self.known_opaque:
                    self.opaque[disp_inst] = self.known_opaque[disp_inst]
                    continue

                inst_repl: dict[tuple[str, str], str] | None = None
                if key is not None:
                    if "count" in attrs:
                        inst_repl = {("count", "index"): str(key)}
                    else:
                        fe_src = render_src(attrs["for_each"].expr, n)
                        inst_repl = {
                            ("each", "key"): json.dumps(key),
                            ("each", "value"): f"({fe_src})[{json.dumps(key)}]",
                        }

                snap = (
                    {k: list(v) for k, v in self.out.items()},
                    dict(self.address_map),
                    dict(self.notes),
                    dict(self.extra_files),
                    list(self.unsupported_rule_args),
                    dict(self.module_versions),
                    set(self.local_module_dirs),
                    set(self.names),
                    dict(self.opaque),
                    dict(self.probe),
                )
                try:
                    if not isinstance(source_val, str) or not source_val:
                        raise ExpandError("module source must be a literal string")
                    child_downloaded = False
                    if source_val.startswith(("./", "../")):
                        candidate = d / source_val
                        resolved = candidate.resolve()
                        if not _is_within(resolved, self.boundary):
                            raise ExpandError(
                                f"local source {source_val!r} escapes repository boundary"
                            )
                        if _has_symlink_between(self.boundary, candidate):
                            raise ExpandError(f"local source {source_val!r} uses a symbolic link")
                        cd = resolved
                    else:
                        mod_key = ".".join((*key_path, m))
                        if mod_key not in self.installed:
                            raise ExpandError("is not downloaded, run `terraform get` first")
                        raw_dir = self.installed[mod_key].get("Dir", "")
                        if not isinstance(raw_dir, str) or not raw_dir:
                            raise ExpandError("modules.json entry has no Dir")
                        candidate = self.root / raw_dir
                        resolved = candidate.resolve()
                        if not _is_within(resolved, self.modules_root):
                            raise ExpandError(
                                f"downloaded module dir {raw_dir!r} is outside .terraform/modules"
                            )
                        if _has_symlink_between(self.modules_root, candidate):
                            raise ExpandError(
                                f"downloaded module dir {raw_dir!r} uses a symbolic link"
                            )
                        cd = resolved
                        child_downloaded = True
                    if not cd.is_dir():
                        raise ExpandError(f"folder missing: {source_val}")
                    child_args = {
                        k: render_src(a.expr, n, (), inst_repl)
                        for k, a in attrs.items()
                        if k not in _META_ARGS
                    }
                    self._module(
                        d=cd,
                        path=(*path, iname),
                        display_path=(*display_path, disp_seg),
                        key_path=(*key_path, m),
                        args=child_args,
                        stack=[*stack, d],
                        is_downloaded=child_downloaded or is_downloaded,
                    )
                except (ExpandError, HclSyntaxError, HclLimitError) as exc:
                    (
                        self.out,
                        self.address_map,
                        self.notes,
                        self.extra_files,
                        self.unsupported_rule_args,
                        self.module_versions,
                        self.local_module_dirs,
                        self.names,
                        self.opaque,
                        self.probe,
                    ) = snap
                    self.opaque[disp_inst] = str(exc)

    def _render_new_rule(
        self,
        b: Block,
        n: str,
        pre: str,
        rname: str,
        direction: str,
        real_addr: str,
        render_src: Any,
        *,
        inst_repl: dict[tuple[str, str], str] | None = None,
    ) -> str:
        lines = [f'  type = "{direction}"']
        attrs = {a.name: a for a in b.body.items if isinstance(a, Attribute)}
        has_from_port = False
        has_to_port = False
        for k, a in attrs.items():
            if k in ("count", "for_each", "depends_on"):
                continue
            if k not in _NEW_RULE_ALLOWED_ARGS:
                self.unsupported_rule_args.append(f"{real_addr}.{k}")
                continue
            expr = render_src(a.expr, n, (), inst_repl)
            if expr.strip() == "null":
                continue
            if k == "from_port":
                has_from_port = True
                lines.append(f"  {k} = {expr}")
            elif k == "to_port":
                has_to_port = True
                lines.append(f"  {k} = {expr}")
            elif k == "ip_protocol":
                lines.append(f"  protocol = {expr}")
            elif k == "cidr_ipv4":
                lines.append(f"  cidr_blocks = [{expr}]")
            elif k == "cidr_ipv6":
                lines.append(f"  ipv6_cidr_blocks = [{expr}]")
            elif k == "referenced_security_group_id":
                lines.append(f"  source_security_group_id = {expr}")
            elif k == "prefix_list_id":
                lines.append(f"  prefix_list_ids = [{expr}]")
            elif k == "tags":
                continue
            else:
                lines.append(f"  {k} = {expr}")
        if not has_from_port and not has_to_port:
            lines.extend(["  from_port = 0", "  to_port = 0"])
        for item in b.body.items:
            if isinstance(item, Block):
                lines.append("  " + render_src(item, n, (), inst_repl))
        return (
            f'resource "aws_security_group_rule" "{pre}{rname}__new{direction}" {{\n'
            + "\n".join(lines)
            + "\n}"
        )


def expand_folder(root_dir: Path, *, out_dir: Path | None = None) -> ExpandedFolder:
    """Expand modules and newer SG rule types in ``root_dir`` into a flat directory.

    If ``root_dir`` has no ``module`` blocks and none of the newer rule types,
    ``has_transforms`` is False and ``effective_dir`` points to ``root_dir`` unchanged.
    """
    root = Path(root_dir).resolve()
    if not root.is_dir() or not folder_has_modules_or_new_rules(root):
        return ExpandedFolder(root_dir=root, flat_dir=None, has_transforms=False)

    keys: dict[str, list[Any] | None] = {}
    known_opaque: dict[str, str] = {}
    flat: _Flattener | None = None

    for _ in range(_MAX_PASSES):
        flat = _Flattener(root, keys=keys, known_opaque=known_opaque).run()
        new_probes = [q for q in flat.probe if q not in keys]
        new_opaque = set(flat.opaque) - set(known_opaque)
        known_opaque.update(flat.opaque)
        if new_opaque:
            continue
        if not new_probes:
            break
        with tempfile.TemporaryDirectory(prefix="cloudspartanx-probe-") as tmp:
            probe_dir = Path(tmp) / "cfg"
            probe_dir.mkdir()
            for name, chunks in flat.out.items():
                (probe_dir / f"{name}.tf").write_text(
                    "\n\n".join(chunks) + "\n", encoding="utf-8", newline="\n"
                )
            probe_lines = [
                f'resource "aws_vpc" "probe__{q}" {{\n'
                f"  {flat.probe[q][0]} = {flat.probe_src[q]}\n"
                f"}}"
                for q in new_probes
            ]
            (probe_dir / "zz_probe.tf").write_text(
                "\n".join(probe_lines) + "\n", encoding="utf-8", newline="\n"
            )
            norm = normalize_directory(probe_dir, now=_NOW)
            for q in new_probes:
                if norm.resources is None:
                    keys[q] = None
                    continue
                rs = [
                    r for r in norm.resources if r.address.split("[", 1)[0] == f"aws_vpc.probe__{q}"
                ]
                if any(r.support_status.value == "UNKNOWN" for r in rs):
                    keys[q] = None
                elif not rs:
                    # count = 0 or empty for_each: no instances. A folder that cannot be
                    # evaluated says nothing about the number, and nothing is not zero.
                    keys[q] = None if norm.status.value == "INVALID" else []
                else:
                    keys[q] = [json.loads(r.address.split("[", 1)[1][:-1]) for r in rs]

    assert flat is not None
    # Part C: any module probe still unresolved after the last pass must be Not checked
    for q in flat.probe:
        if q not in flat.unjudged and (q not in keys or keys[q] is None):
            key = f"module.{q}"
            if key not in flat.opaque and q not in flat.opaque:
                flat.opaque[key] = "module count/for_each could not be resolved after max passes"
    if out_dir is None:
        target = Path(tempfile.mkdtemp(prefix="cloudspartanx-flat-"))
    else:
        target = Path(out_dir)
        target.mkdir(parents=True, exist_ok=True)
    for name, chunks in flat.out.items():
        (target / f"{name}.tf").write_text(
            "\n\n".join(chunks) + "\n", encoding="utf-8", newline="\n"
        )
    lock_file = root / ".terraform.lock.hcl"
    if lock_file.is_file() and not lock_file.is_symlink():
        (target / ".terraform.lock.hcl").write_bytes(lock_file.read_bytes())

    return ExpandedFolder(
        root_dir=root,
        flat_dir=target,
        has_transforms=True,
        address_map=flat.address_map,
        opaque=flat.opaque,
        notes=flat.notes,
        extra_files=flat.extra_files,
        unsupported_rule_args=flat.unsupported_rule_args,
        module_versions=flat.module_versions,
        local_module_dirs=flat.local_module_dirs,
    )
