"""``cloudspartanx stages``: what runs in each stage, and how two stages differ (second day, B-03).

It reads the files that ``kubectl apply -k`` reads: a base and one overlay for each stage. They
are JSON, which Kubernetes reads too, so no package is needed. Only what these files use is
understood: ``resources`` and strategic merge ``patches``. Anything else stops with an error,
so it is never left out without a word.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

_KEYS = {"apiVersion", "kind", "resources", "patches"}
Objects = dict[tuple[str, str], dict[str, Any]]


def _read(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _merge(old: Any, patch: Any) -> Any:
    """Maps are merged key by key. Lists of named things are merged by name."""
    if isinstance(old, dict) and isinstance(patch, dict):
        out = dict(old)
        for key, value in patch.items():
            if key.startswith("$"):
                raise ValueError(f"the patch word {key} is not understood here")
            out[key] = _merge(old[key], value) if key in old else value
        return out
    named = isinstance(old, list) and isinstance(patch, list)
    if named and all(isinstance(x, dict) and "name" in x for x in [*old, *patch]):
        byname = {x["name"]: x for x in old}
        for item in patch:
            byname[item["name"]] = _merge(byname.get(item["name"], {}), item)
        return list(byname.values())
    return patch


def _key(item: dict[str, Any]) -> tuple[str, str]:
    return str(item["kind"]), str(item["metadata"]["name"])


def render(folder: Path) -> Objects:
    """Every object of one kustomization folder, with its patches applied."""
    plan = _read(folder / "kustomization.yaml")
    if unknown := set(plan) - _KEYS:
        raise ValueError(f"{folder.name}: {', '.join(sorted(unknown))} is not understood here")
    found: Objects = {}
    for name in plan.get("resources", []):
        path = folder / name
        if path.is_dir():
            found.update(render(path))
            continue
        document = _read(path)
        for item in document["items"] if document.get("kind") == "List" else [document]:
            found[_key(item)] = item
    for entry in plan.get("patches", []):
        patch = _read(folder / entry["path"])
        if _key(patch) not in found:
            raise ValueError(f"{entry['path']} changes something that does not exist")
        found[_key(patch)] = _merge(found[_key(patch)], patch)
    return found


def _flat(value: Any, path: str = "") -> dict[str, str]:
    if isinstance(value, dict) and value:
        pairs = ((f"{path}.{k}" if path else k, v) for k, v in value.items())
    elif isinstance(value, list) and value:
        pairs = (
            (f"{path}[{v['name'] if isinstance(v, dict) and 'name' in v else i}]", v)
            for i, v in enumerate(value)
        )
    else:
        return {path: json.dumps(value)}
    return {k: v for name, item in pairs for k, v in _flat(item, name).items()}


def differences(first: Objects, second: Objects, names: tuple[str, str]) -> list[str]:
    lines = []
    for key in sorted(set(first) | set(second)):
        label = "/".join(key)
        if key not in first or key not in second:
            lines.append(f"{label}: only in {names[0] if key in first else names[1]}")
            continue
        one, two = _flat(first[key]), _flat(second[key])
        for path in sorted(set(one) | set(two)):
            if one.get(path) != two.get(path):
                lines.append(
                    f"{label} {path}: {one.get(path, 'not set')} -> {two.get(path, 'not set')}"
                )
    return lines


def _command(args: argparse.Namespace) -> int:
    overlays = Path(args.root) / "overlays"
    try:
        known = sorted(p.name for p in overlays.iterdir() if p.is_dir())
        for stage in args.stage:
            if stage not in known:
                print(f"Error: there is no stage {stage}", file=sys.stderr)
                print(f"Next: choose one of: {', '.join(known)}", file=sys.stderr)
                return 3
        if args.what == "show" and len(args.stage) == 1:
            items = [v for _, v in sorted(render(overlays / args.stage[0]).items())]
            print(json.dumps({"apiVersion": "v1", "kind": "List", "items": items}, indent=2))
            return 0
        if args.what == "diff" and len(args.stage) == 2:
            one, two = args.stage
            lines = differences(render(overlays / one), render(overlays / two), (one, two))
            print("\n".join(lines) or f"No difference between {one} and {two}.")
            return 0
        print("Error: use: stages show STAGE, or stages diff STAGE STAGE", file=sys.stderr)
        return 3
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        print("Next: run it in the folder of the repository, or give --root", file=sys.stderr)
        return 3


def add_commands(sub: Any) -> None:
    p = sub.add_parser("stages", help="Show a stage of the Kubernetes files, or compare two")
    p.add_argument("what", choices=["show", "diff"])
    p.add_argument("stage", nargs="+", help="test or production")
    p.add_argument("--root", default="deploy/kubernetes", help="Folder of the Kubernetes files")
    p.set_defaults(func=_command)
