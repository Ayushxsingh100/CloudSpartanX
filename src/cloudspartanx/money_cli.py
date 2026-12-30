"""The ``money`` commands. They read saved snapshots; nothing in AWS is changed."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import date, timedelta
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from cloudspartanx import clock
from cloudspartanx.money import (
    ESTIMATE_NOTE,
    cost_today,
    emergency_list,
    emergency_view,
    fetch_cost_explorer_bill,
    forecast_month,
    totals_of,
)
from cloudspartanx.money_history import (
    History,
    explain,
    forecast,
    history_view,
    in_currency,
    last_month_result,
    load_settings,
    make_history,
    moment,
    month_of,
    offer_rule,
    what_if,
)


def add_parser(sub: Any) -> None:
    money = sub.add_parser("money", help="Money guard: spend, forecast, why, what-if, emergency")
    commands = money.add_subparsers(dest="money_command", required=True)

    def command(name: str, text: str) -> argparse.ArgumentParser:
        parser: argparse.ArgumentParser = commands.add_parser(name, help=text)
        parser.add_argument("--settings", help="Settings file with budget and currency")
        parser.set_defaults(func=run)
        return parser

    def source(parser: argparse.ArgumentParser) -> None:
        group = parser.add_mutually_exclusive_group(required=True)
        group.add_argument("--data", help="Data folder of watch")
        group.add_argument("--scan-set", help="Scan set folder or scan-set.json")
        group.add_argument("--snapshot", help="Snapshot JSON file")

    source(command("today", "Cost per hour, day and month"))
    emergency = command("emergency", "Most expensive running resources first")
    source(emergency)
    emergency.add_argument("--spent", default="0", help="USD spent so far, with --snapshot")
    emergency.add_argument("--budget", default="0", help="Monthly USD budget, with --snapshot")

    command("history", "Cost of each day, from the data of watch").add_argument(
        "--data", required=True, help="Data folder of watch"
    )
    ahead = command("forecast", "Cost of this month: low, middle, high")
    which = ahead.add_mutually_exclusive_group(required=True)
    which.add_argument("--data", help="Data folder of watch")
    which.add_argument("--daily", help="Comma-separated complete daily USD values")
    ahead.add_argument("--spent", default="0", help="USD spent so far, with --daily")
    ahead.add_argument("--days-remaining", type=int, default=15, help="With --daily")
    ahead.add_argument("--budget", help="Monthly USD budget")

    why = command("why", "Why one period cost more or less than another")
    why.add_argument("--data", required=True, help="Data folder of watch")
    why.add_argument("--from", dest="start", required=True, help="First day of the period")
    why.add_argument("--to", required=True, help="Last day of the period")
    why.add_argument("--against", required=True, help="First day of the period to compare with")
    why.add_argument("--until", required=True, help="Last day of that period")
    why.add_argument("--out", help="Save the offered guard rule into this rules file")

    replay = command("whatif", "Replay other hour limits on the saved history")
    replay.add_argument("--data", required=True, help="Data folder of watch")
    replay.add_argument("--rule", required=True, action="append", help="Rules file (repeatable)")
    replay.add_argument("--hours", default="4,6,12,24", help="Comma-separated hour limits")

    bill = command("bill", "Read the real bill from Cost Explorer (opt-in, AWS charges for it)")
    bill.add_argument("--use-cost-explorer", action="store_true")
    bill.add_argument("--yes", action="store_true", help="Do not ask; accept the $0.01 charge")
    bill.add_argument("--start", help="First day, default: first day of this month")
    bill.add_argument("--end", help="Day after the last one, default: today")
    bill.add_argument("--profile")
    bill.add_argument("--region", default="us-east-1")
    bill.add_argument("--data", help="Folder that remembers the day of the last request")


def run(args: argparse.Namespace) -> int:
    try:
        settings = load_settings(Path(args.settings) if args.settings else None)
        out = _COMMANDS[args.money_command](args, settings)
    except InvalidOperation:
        print("Error: an amount is not a number", file=sys.stderr)
        return 3
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3
    if out is None:
        return 3
    print(json.dumps(in_currency(out, settings), indent=2))
    return 0


def _store(data: str) -> Any:
    from cloudspartanx.watcher import WatchStore

    if not (Path(data) / "watcher.db").is_file():
        raise ValueError(f"{data} holds no data of watch")
    return WatchStore(Path(data))


def _history(data: str) -> History:
    store = _store(data)
    try:
        return make_history(store.money_rows())
    finally:
        store.close()


def _snapshots(args: argparse.Namespace) -> list[dict[str, Any]]:
    """The newest snapshot of every account and region."""
    if args.data:
        history = _history(args.data)
        if not history.parts:
            raise ValueError("there is no snapshot yet; run watch first")
        return [history.parts[part][-1].snapshot for part in sorted(history.parts)]
    from cloudspartanx.scan_set import load_scan_set

    index, snapshots = load_scan_set(Path(args.scan_set))
    if not snapshots:
        raise ValueError("the scan set has no snapshot")
    return snapshots


def _missing_parts(args: argparse.Namespace) -> list[str]:
    """The accounts and regions of a scan set that have no snapshot at all."""
    if not args.scan_set:
        return []
    from cloudspartanx.scan_set import load_scan_set, missing_parts

    index, _ = load_scan_set(Path(args.scan_set))
    return missing_parts(index)


def _with_missing(out: dict[str, Any], missing: list[str]) -> dict[str, Any]:
    if missing:
        out["at_least"] = True
        out["not_read"] = sorted([*out.get("not_read", []), *missing])
        if not out["monthly_label"].startswith("at least "):
            out["monthly_label"] = f"at least {out['monthly_label']}"
    return out


def _today(args: argparse.Namespace, _settings: Any) -> dict[str, Any]:
    if args.snapshot:
        data = json.loads(Path(args.snapshot).read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("resources"), list):
            raise ValueError("the file is not a snapshot: it has no list of resources")
        return cost_today(data)
    snapshots = _snapshots(args)
    out = totals_of(snapshots)
    out["read_at"] = min(str(s.get("captured_at") or "") for s in snapshots)
    return _with_missing(out, _missing_parts(args))


def _emergency(args: argparse.Namespace, _settings: Any) -> dict[str, Any]:
    if args.snapshot:
        from cloudspartanx.snapshot import load_snapshot

        return emergency_view(
            load_snapshot(Path(args.snapshot)),
            spent_usd=Decimal(args.spent),
            budget_usd=Decimal(args.budget),
        )
    return _with_missing(emergency_list(_snapshots(args)), _missing_parts(args))


def _show_history(args: argparse.Namespace, _settings: Any) -> dict[str, Any]:
    return history_view(_history(args.data))


def _forecast(args: argparse.Namespace, settings: Any) -> dict[str, Any]:
    budget = Decimal(args.budget) if args.budget is not None else settings.budget
    if args.daily is not None:
        return forecast_month(
            [Decimal(x.strip()) for x in args.daily.split(",") if x.strip()],
            spent_so_far_usd=Decimal(args.spent),
            days_remaining=args.days_remaining,
            budget_usd=budget,
        )
    store = _store(args.data)
    try:
        history = make_history(store.money_rows())
        now = clock.utc_now()
        out = forecast(history, now, budget)
        if out["status"] == "ok":
            store.save_forecast(out["month"], out)
        start, _ = month_of(now)
        before, _ = month_of(start - timedelta(seconds=1))
        saved = store.forecast_of(before.strftime("%Y-%m"))
        if saved:
            out["last_month"] = last_month_result(history, now, saved)
        return out
    finally:
        store.close()


def _why(args: argparse.Namespace, _settings: Any) -> dict[str, Any]:
    history = _history(args.data)
    period = (moment(args.start), moment(args.to, end=True))
    against = (moment(args.against), moment(args.until, end=True))
    for start, end in (period, against):
        if end <= start:
            raise ValueError("a period must end after it starts")
    out = explain(history, period, against)
    offer = offer_rule(history, out)
    if offer is None:
        out["offered_rule"] = None
        out["offer_note"] = "no guard rule type can watch for this cause"
        return out
    from cloudspartanx.guard_rules import add_to_rules_file, prepare_rule

    rule = prepare_rule(offer["template"], offer["params"])
    out["offered_rule"] = offer
    if args.out:
        add_to_rules_file(Path(args.out), offer["title"], rule, "Medium")
        out["offered_rule"] = {**offer, "saved_to": args.out}
    return out


def _whatif(args: argparse.Namespace, _settings: Any) -> dict[str, Any]:
    from cloudspartanx.guard_rules import load_rules_file

    rules = [
        rule
        for path in args.rule
        for rule in load_rules_file(Path(path))
        if rule["template"] in ("max_hours", "gpu_max_hours")
    ]
    if not rules:
        raise ValueError("the rules file has no rule about running hours")
    limits = [int(x.strip()) for x in args.hours.split(",") if x.strip()]
    history = _history(args.data)
    gaps = len(history.gaps)
    return {
        "values": what_if(history, rules, limits),
        "unknown_time_in_history": gaps,
        "note": ESTIMATE_NOTE,
    }


def _bill(args: argparse.Namespace, _settings: Any) -> dict[str, Any] | None:
    if not args.use_cost_explorer:
        print(
            "Cost Explorer is off by default (AWS charges $0.01/request). "
            "Pass --use-cost-explorer to opt in.",
            file=sys.stderr,
        )
        return None
    today = clock.utc_now().date()
    first = today.replace(day=1)
    if first == today:
        first = (today - timedelta(days=1)).replace(day=1)
    start, end = args.start or first.isoformat(), args.end or today.isoformat()
    # Checked before anything is asked: AWS may charge for a request that it refuses.
    if date.fromisoformat(start) >= date.fromisoformat(end):
        raise ValueError("--end must be a later day than --start")
    folder = Path(args.data) if args.data else Path.home() / ".cloudspartanx"
    marker = folder / "cost_explorer_day.txt"
    if marker.is_file() and marker.read_text(encoding="utf-8").strip() == today.isoformat():
        print(
            "Not run: Cost Explorer was already asked today, and every request costs money.",
            file=sys.stderr,
        )
        return None
    if not args.yes:
        print(
            "AWS charges $0.01 for this request. Type yes to run it: ",
            end="",
            file=sys.stderr,
            flush=True,
        )
        try:
            answer = sys.stdin.readline().strip().lower()
        except (OSError, EOFError):
            answer = ""
        if answer != "yes":
            print("Not run.", file=sys.stderr)
            return None
    from cloudspartanx.aws_session import create_cost_explorer_session

    session = create_cost_explorer_session(profile=args.profile, region=args.region)
    folder.mkdir(parents=True, exist_ok=True)
    # Written first: a request that fails may still be charged.
    marker.write_text(today.isoformat() + "\n", encoding="utf-8", newline="\n")
    return fetch_cost_explorer_bill(session, use_cost_explorer=True, start_date=start, end_date=end)


_COMMANDS = {
    "today": _today,
    "emergency": _emergency,
    "history": _show_history,
    "forecast": _forecast,
    "why": _why,
    "whatif": _whatif,
    "bill": _bill,
}
