"""The ``guardian`` and ``architect`` commands. Both only read."""

from __future__ import annotations

import argparse
import json
import sys
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

_WHY_NOT_JUDGED = "there is no saved data; run watch first"


def add_parser(sub: Any) -> None:
    guardian = sub.add_parser("guardian", help="Checks, habits and the weekly three points")
    guardian.add_argument("what", nargs="?", choices=("habits", "weekly"))
    guardian.add_argument(
        "--checks", action="store_true", help="Show which checks exist for which cloud"
    )
    guardian.add_argument("--snapshot", help="Snapshot JSON file")
    guardian.add_argument("--scan-set", help="Scan set folder or scan-set.json")
    guardian.add_argument("--data", help="Data folder of watch, for habits and weekly")
    guardian.add_argument("--weekly", action="store_true", help="Show immediate + top 3 digest")
    guardian.add_argument("--settings", help="Settings file, for its time zone")
    guardian.add_argument("--out", help="habits: save the rules into this rules file")
    guardian.set_defaults(func=run_guardian)

    architect = sub.add_parser("architect", help="Recommend a tested setup (no Terraform output)")
    architect.add_argument("--request", help="What you need, in one sentence")
    architect.add_argument("--kind", help="App kind (static, web, container, serverless, job...)")
    architect.add_argument("--db", action="store_true", help="Needs a relational database")
    architect.add_argument("--no-db", action="store_true", help="Does not need a database")
    architect.add_argument("--ha", action="store_true", help="Must not go down")
    architect.add_argument("--budget", help="Monthly budget in USD")
    architect.add_argument("--region", help="Target AWS region")
    architect.add_argument("--users", type=int, help="Expected users")
    architect.set_defaults(func=run_architect)


def run_guardian(args: argparse.Namespace) -> int:
    if args.checks:
        from cloudspartanx.guardian_checks import table_as_text

        print(table_as_text())
        return 0
    try:
        out = _guardian(args)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3
    print(json.dumps(out, indent=2))
    return 0


def _guardian(args: argparse.Namespace) -> dict[str, Any]:
    from cloudspartanx.guardian import run_guardian_checks, weekly_top_three
    from cloudspartanx.guardian_checks import run_all_checks

    if args.what:
        if not args.data:
            raise ValueError(f"guardian {args.what} needs --data")
        return _habits(args) if args.what == "habits" else _weekly(args.data)
    if args.scan_set:
        from cloudspartanx.set_views import ScanSet, guardian_on_set

        out: dict[str, Any] = guardian_on_set(ScanSet(Path(args.scan_set)))
    elif args.snapshot:
        snap = json.loads(Path(args.snapshot).read_text(encoding="utf-8"))
        # A file without a schema is not a snapshot of a scan: only the basic checks fit it.
        out = run_all_checks(snap) if "schema" in snap else run_guardian_checks(snap)
    else:
        raise ValueError("give --snapshot or --scan-set")
    return weekly_top_three(out["findings"]) if args.weekly else out


def _habits(args: argparse.Namespace) -> dict[str, Any]:
    from cloudspartanx.guard_rules import add_to_rules_file, prepare_rule
    from cloudspartanx.habits import find_habits
    from cloudspartanx.money_cli import _history
    from cloudspartanx.money_history import load_settings

    settings = load_settings(Path(args.settings) if args.settings else None)
    out = find_habits(_history(args.data), settings.timezone)
    if args.out:
        for habit in out["habits"]:
            rule = prepare_rule(habit["rule"]["template"], habit["rule"]["params"])
            add_to_rules_file(Path(args.out), habit["habit"], rule, "Medium")
        out["saved_to"] = args.out if out["habits"] else None
    return out


def _weekly(data: str) -> dict[str, Any]:
    from cloudspartanx.guardian import weekly_top_three
    from cloudspartanx.guardian_checks import run_all_checks
    from cloudspartanx.money_cli import _store
    from cloudspartanx.money_history import make_history

    store = _store(data)
    try:
        history = make_history(store.money_rows())
        if not history.parts:
            raise ValueError(_WHY_NOT_JUDGED)
        findings: dict[str, dict[str, Any]] = {}
        unknown: list[dict[str, str]] = []
        for part in sorted(history.parts):
            result = run_all_checks(history.parts[part][-1].snapshot)
            for item in result["findings"]:
                findings[f"{item['check_id']}|{item['resource_key']}"] = item
            unknown += result["not_checked"]
        # The list counts each point by itself, also two points about one resource.
        pool = [{**item, "resource_key": point} for point, item in findings.items()]
        ranked = weekly_top_three(pool, shown_counts=store.shown_counts())
        store.count_shown([item["resource_key"] for item in ranked["top_three"]])
    finally:
        store.close()
    return {
        "immediate": [findings[i["resource_key"]] for i in ranked["immediate"]],
        "top_three": [findings[i["resource_key"]] for i in ranked["top_three"]],
        "remaining_count": ranked["remaining_count"],
        "not_checked": sorted({f"{n['check_id']}: {n['reason']}" for n in unknown}),
    }


def run_architect(args: argparse.Namespace) -> int:
    try:
        from cloudspartanx.architect import read_request, recommend_setup

        facts: dict[str, Any] = read_request(args.request) if args.request else {}
        # What was given as an option wins over what the sentence says.
        given = {
            "kind": args.kind,
            "needs_db": True if args.db else False if args.no_db else None,
            "ha": True if args.ha else None,
            "budget_usd": None if args.budget is None else Decimal(args.budget),
            "region": args.region,
            "users": args.users,
        }
        facts.update({k: v for k, v in given.items() if v is not None})
        out = recommend_setup(**facts)
    except InvalidOperation:
        print("Error: the budget is not a number", file=sys.stderr)
        return 3
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3
    print(json.dumps(out, indent=2))
    return 0
