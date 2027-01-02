"""Make ``docs/openapi.json`` and the list of routes in ``docs/API.md`` from the code.

    python tools/api_docs.py            # write them
    python tools/api_docs.py --check    # exit 1 when they differ from the code (CI does this)

The examples are in ``docs/api_examples.json``. A test sends every one of them to the real API, in
the order of that file: ``tests/api/test_day2_G.py``.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "engine")]

BEGIN = "<!-- routes: made by tools/api_docs.py, do not edit by hand -->"
END = "<!-- routes: end -->"
SHOWN = 240  # letters of an example body in API.md; openapi.json has all of it


def spec() -> dict[str, Any]:
    dummy = "postgresql://docs:docs@127.0.0.1:1/docs"  # no database is opened
    # The app that the module makes by itself wants an address too. It is not used.
    os.environ.setdefault("CSX_DATABASE_URL", dummy)
    from cloudspartanx_api.app import create_app
    from cloudspartanx_api.config import Settings

    settings = Settings(database_url=dummy, cors_origins=())
    return create_app(settings).openapi()


def examples(root: Path) -> dict[str, list[dict[str, Any]]]:
    steps = json.loads((root / "docs" / "api_examples.json").read_text(encoding="utf-8"))
    out: dict[str, list[dict[str, Any]]] = {}
    for step in steps:
        shown = {k: v for k, v in step.items() if k not in ("route", "save", "before")}
        out.setdefault(step["route"], []).append(shown)
    return out


def openapi_text(doc: dict[str, Any], found: dict[str, list[dict[str, Any]]]) -> str:
    for path, operations in doc["paths"].items():
        for method, operation in operations.items():
            operation["x-examples"] = found.get(f"{method.upper()} {path}", [])
    return json.dumps(doc, indent=1, sort_keys=True) + "\n"


def route_list(doc: dict[str, Any], found: dict[str, list[dict[str, Any]]]) -> str:
    lines = [
        BEGIN,
        "",
        "## Every route, with an example",
        "",
        "`$name` stands for a value from an earlier answer. `as` is who sends it; nobody means",
        "without a token. The whole examples are in [openapi.json](openapi.json).",
        "",
    ]
    for path in sorted(doc["paths"]):
        for method in sorted(doc["paths"][path]):
            route = f"{method.upper()} {path}"
            if not found.get(route):
                raise SystemExit(f"{route} has no example in docs/api_examples.json")
            first = found[route][0]
            said = f"- `{route}` — as {first['as'] or 'nobody'}, answers {first['status']}"
            if query := first.get("query"):
                said += f", query `{query}`"
            if body := first.get("body"):
                text = json.dumps(body)
                text = text if len(text) <= SHOWN else text[:SHOWN] + " ..."
                said += f", body `{text}`"
            lines.append(said)
    return "\n".join([*lines, "", END])


def with_routes(page: str, routes: str) -> str:
    if BEGIN in page:
        before, rest = page.split(BEGIN, 1)
        return before + routes + rest.split(END, 1)[1]
    return page.rstrip("\n") + "\n\n" + routes + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="change nothing, only compare")
    parser.add_argument("--root", default=str(ROOT), help="the folder that holds docs/")
    args = parser.parse_args()
    root = Path(args.root)
    doc, found = spec(), examples(root)
    page = (root / "docs" / "API.md").read_text(encoding="utf-8")
    wanted = {
        "docs/API.md": with_routes(page, route_list(doc, found)),
        "docs/openapi.json": openapi_text(doc, found),
    }
    differ = []
    for name, text in wanted.items():
        path = root / name
        if not path.is_file() or path.read_text(encoding="utf-8") != text:
            differ.append(name)
            if not args.check:
                path.write_text(text, encoding="utf-8", newline="\n")
    if args.check and differ:
        print(f"Not as the code says: {', '.join(differ)}. Run: python tools/api_docs.py")
        return 1
    print(
        f"Written: {', '.join(differ) or 'nothing changed'}"
        if not args.check
        else "docs/openapi.json and docs/API.md are as the code says."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
