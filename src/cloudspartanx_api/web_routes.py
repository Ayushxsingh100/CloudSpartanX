"""What the website needs (Phase 25). Every number comes from the functions of the commands."""

# ruff: noqa: B008

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any, Final

from fastapi import Depends, FastAPI, Query, Response

from cloudspartanx.architect import read_request, recommend_setup
from cloudspartanx.clock import utc_now
from cloudspartanx.cost import HOURS_PER_MONTH
from cloudspartanx.dep_graph import build_graph, compute_impact
from cloudspartanx.guard_rules import prepare_rule
from cloudspartanx.guardian import weekly_top_three
from cloudspartanx.guardian_checks import missing_checks, run_all_checks, table_for_people
from cloudspartanx.habits import find_habits
from cloudspartanx.money import (
    ESTIMATE_NOTE,
    emergency_list,
    load_region_prices,
    resource_lines,
    totals_of,
)
from cloudspartanx.money_history import (
    History,
    explain,
    forecast,
    history_view,
    make_history,
    moment,
    offer_rule,
    what_if,
)
from cloudspartanx.setup_terraform import terraform_for
from cloudspartanx_api import ai_facts
from cloudspartanx_api.auth import Principal, can_perform
from cloudspartanx_api.db import append_audit_event, connect, user_tx, verify_audit_chain
from cloudspartanx_api.schemas import (
    ArchitectRequest,
    MoneySettingsRequest,
    NoteRequest,
    NoteTextRequest,
    ReadMessagesRequest,
    ReportPlanRequest,
    TilesRequest,
    redact_and_scrub,
)

MOST_NEWS: Final = 200
MOST_FOUND: Final = 20
TILES: Final = ("severity", "scans", "gaps", "fixes", "money", "three", "rules", "risk")
_Q4: Final = Decimal("0.0001")


def _iso(value: datetime | None) -> str | None:
    return value.astimezone(UTC).isoformat() if value else None


def _earlier_versions(cur: Any, pid: str, fix: dict[str, Any]) -> list[tuple[dict, list]]:
    """The versions that this fix replaced, oldest first, each with its approvals."""
    cur.execute(
        "SELECT x.id, x.state, x.created_at, x.created_by, x.changes_by, x.changes_at, "
        "r.status AS check_status, r.created_at AS checked_at "
        "FROM fixes x LEFT JOIN runs r ON r.id = x.check_run_id "
        "WHERE x.project_id = %s AND x.resource = %s AND x.created_at < %s "
        "ORDER BY x.created_at DESC, x.id DESC",
        (pid, fix["resource"], fix["created_at"]),
    )
    found: list[tuple[dict, list]] = []
    for row in cur.fetchall():
        if row["state"] != "replaced":
            break  # an older story of this resource, which ended by itself
        cur.execute(
            "SELECT user_id, created_at FROM fix_approvals "
            "WHERE project_id = %s AND fix_id = %s ORDER BY seq",
            (pid, row["id"]),
        )
        found.insert(0, (row, cur.fetchall()))
    return found


def add_web_routes(
    app: FastAPI, get_principal: Callable[..., Principal], require_db: Callable[[], str]
) -> None:
    from cloudspartanx_api.app import ApiError, _get_roles, _parse_uuid, _require_project_access

    project = "/v1/projects/{project_id}"

    def _bad(detail: str) -> ApiError:
        return ApiError(422, "validation_error", "Validation failed", detail)

    def _missing() -> ApiError:
        return ApiError(404, "not_found", "Not found")

    def _may(cur: Any, principal: Principal, pid: str, action: str) -> bool:
        roles = _get_roles(cur, pid, principal.user_id)
        return can_perform(principal, roles, action=action, project_id=pid)

    def _payloads(cur: Any, pid: str) -> list[dict[str, Any]]:
        return [row["payload"] for row in ai_facts.latest_snapshots(cur, pid)]

    def _history(cur: Any, pid: str) -> History:
        cur.execute(
            "SELECT captured_at, account_hash, region, payload FROM snapshots "
            "WHERE project_id = %s ORDER BY captured_at, id",
            (pid,),
        )
        return make_history(
            [
                (
                    r["captured_at"].isoformat(),
                    r["account_hash"],
                    r["region"],
                    json.dumps(r["payload"]),
                    "",
                )
                for r in cur.fetchall()
            ]
        )

    def _settings(cur: Any, pid: str) -> tuple[Decimal | None, str]:
        cur.execute("SELECT budget_usd, timezone FROM project_money WHERE project_id = %s", (pid,))
        row = cur.fetchone()
        return (row["budget_usd"], row["timezone"]) if row else (None, "UTC")

    # -- money ------------------------------------------------------------------

    @app.get(project + "/money")
    def money(project_id: str, principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            payloads = _payloads(cur, pid)
            history = _history(cur, pid)
            budget, timezone = _settings(cur, pid)
        out: dict[str, Any] = {
            "budget_usd": None if budget is None else str(budget),
            "timezone": timezone,
            "today": None,
            "emergency": None,
            "forecast": None,
            "days": None,
            "note": ESTIMATE_NOTE,
        }
        if payloads:
            out["today"] = totals_of(payloads)
            out["today"]["read_at"] = min(str(s.get("captured_at") or "") for s in payloads)
            out["emergency"] = emergency_list(payloads)
            out["forecast"] = forecast(history, utc_now(), budget)
            out["days"] = history_view(history)
        return out

    @app.put(project + "/money/settings")
    def money_settings(
        project_id: str,
        body: MoneySettingsRequest,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        try:
            ai_facts.zone_of(body.timezone)
        except ValueError as exc:
            raise _bad(str(exc)) from exc
        budget = None if body.budget_usd is None else Decimal(body.budget_usd)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="admin")
            cur.execute(
                """
                INSERT INTO project_money (project_id, budget_usd, timezone, changed_by)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (project_id) DO UPDATE SET budget_usd = excluded.budget_usd,
                  timezone = excluded.timezone, changed_by = excluded.changed_by,
                  changed_at = now()
                """,
                (pid, budget, body.timezone, principal.user_id),
            )
            append_audit_event(
                cur, project_id=pid, actor_id=principal.user_id, action="money.settings"
            )
        return {"budget_usd": body.budget_usd, "timezone": body.timezone}

    @app.get(project + "/money/why")
    def money_why(
        project_id: str,
        start: str = Query(alias="from", max_length=40),
        to: str = Query(max_length=40),
        against: str = Query(max_length=40),
        until: str = Query(max_length=40),
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        try:
            period = (moment(start), moment(to, end=True))
            before = (moment(against), moment(until, end=True))
        except ValueError as exc:
            raise _bad("a day is written like 2026-12-01") from exc
        if period[1] <= period[0] or before[1] <= before[0]:
            raise _bad("a period must end after it starts")
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            history = _history(cur, pid)
        try:
            out = explain(history, period, before)
        except ValueError as exc:
            raise _bad(str(exc)) from exc
        offer = offer_rule(history, out)
        out["offered_rule"] = offer
        if offer is None:
            out["offer_note"] = "no guard rule type can watch for this cause"
        return out

    @app.get(project + "/money/whatif")
    def money_whatif(
        project_id: str,
        hours: str = Query(default="4,6,12,24", pattern=r"^\d{1,4}(,\d{1,4}){0,7}$"),
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            cur.execute(
                "SELECT words, template, params, severity FROM guard_rules "
                "WHERE project_id = %s AND template IN ('max_hours', 'gpu_max_hours') "
                "ORDER BY created_at, id",
                (pid,),
            )
            saved = cur.fetchall()
            history = _history(cur, pid)
        rules = [
            {
                **prepare_rule(r["template"], r["params"]),
                "words": r["words"],
                "severity": r["severity"],
            }
            for r in saved
        ]
        return {
            "rules": [r["words"] for r in rules],
            "values": what_if(history, rules, [int(h) for h in hours.split(",")]) if rules else [],
            "unknown_time_in_history": len(history.gaps),
            "note": ESTIMATE_NOTE,
        }

    # -- guardian and architect ---------------------------------------------------

    @app.get(project + "/guardian")
    def guardian(project_id: str, principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            payloads = _payloads(cur, pid)
            history = _history(cur, pid)
            _, timezone = _settings(cur, pid)
        if not payloads:
            return {
                "status": "no_data",
                "findings": [],
                "top_three": [],
                "immediate": [],
                "remaining_count": 0,
                "not_checked": [],
                "habits": None,
                "checks": table_for_people(),
            }  # fmt: off
        found: dict[str, dict[str, Any]] = {}
        unknown: list[dict[str, str]] = []
        for payload in payloads:
            result = run_all_checks(payload)
            for item in result["findings"]:
                found[f"{item['check_id']}|{item['resource_key']}"] = item
            unknown += result["not_checked"]
        # Of the other clouds: what has no check at all is said here too, not only in the table.
        for cloud in sorted({str(p.get("cloud") or "aws") for p in payloads} - {"aws"}):
            unknown += missing_checks(cloud)
        ranked = weekly_top_three([{**item, "resource_key": k} for k, item in found.items()])
        return {
            "status": "ok",
            "findings": [found[k] for k in sorted(found)],
            "top_three": [found[i["resource_key"]] for i in ranked["top_three"]],
            "immediate": [found[i["resource_key"]] for i in ranked["immediate"]],
            "remaining_count": ranked["remaining_count"],
            "not_checked": sorted({f"{n['check_id']}: {n['reason']}" for n in unknown}),
            "habits": find_habits(history, timezone),
            "checks": table_for_people(),
        }

    @app.post(project + "/architect")
    def architect(
        project_id: str, body: ArchitectRequest, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
        facts: dict[str, Any] = read_request(body.request) if body.request else {}
        given = {
            "kind": body.kind,
            "needs_db": body.needs_db,
            "ha": body.ha,
            "budget_usd": None if body.budget_usd is None else Decimal(body.budget_usd),
            "region": body.region,
            "users": body.users,
        }
        facts.update({k: v for k, v in given.items() if v is not None})
        out = recommend_setup(**facts)
        out["terraform"] = (
            terraform_for(out["setup_id"], out["parts"], out["region"])
            if "setup_id" in out
            else None
        )
        return out

    # -- a resource, a finding and a fix -----------------------------------------

    def _record(payload: dict[str, Any], key: str) -> dict[str, Any] | None:
        return next((r for r in payload.get("resources") or [] if r.get("key") == key), None)

    def _resource(cur: Any, pid: str, key: str) -> dict[str, Any]:
        cur.execute(
            """
            SELECT id, account_hash, region, captured_at, payload FROM snapshots
            WHERE project_id = %s ORDER BY captured_at DESC, id DESC LIMIT 100
            """,
            (pid,),
        )
        snapshots = cur.fetchall()
        newest: dict[tuple[str, str], str] = {}
        for snap in snapshots:
            newest.setdefault((snap["account_hash"], snap["region"]), str(snap["id"]))
        seen = [(s, rec) for s in snapshots if (rec := _record(s["payload"], key)) is not None]
        if not seen:
            raise _missing()
        snap, rec = seen[0]
        payload = snap["payload"]
        changes = []
        parts = [
            s
            for s in snapshots
            if (s["account_hash"], s["region"]) == (snap["account_hash"], snap["region"])
        ]  # fmt: off
        for new, old in zip(parts, parts[1:], strict=False):
            after, before = _record(new["payload"], key), _record(old["payload"], key)
            if after is None and before is None:
                continue
            if after is None or before is None:
                word = "appeared" if before is None else "was not in this scan"
                changes.append({"at": _iso(new["captured_at"]), "what": word})
                continue
            old_values, new_values = before.get("attributes") or {}, after.get("attributes") or {}
            for name in sorted(set(old_values) | set(new_values)):
                if old_values.get(name) != new_values.get(name):
                    was, now = json.dumps(old_values.get(name)), json.dumps(new_values.get(name))
                    changes.append(
                        {"at": _iso(new["captured_at"]), "what": f"{name}: {was} to {now}"}
                    )
        prices = load_region_prices(str(snap["region"]))
        cost = [
            {
                "kind": line.kind,
                "monthly_usd": (
                    None
                    if line.hourly is None
                    else str((line.hourly * HOURS_PER_MONTH).quantize(_Q4))
                ),
                "why_unknown": "" if line.hourly is not None else line.why,
            }
            for line in resource_lines(rec, prices)
        ]
        cur.execute(
            """
            SELECT id, rule, severity, state FROM findings
            WHERE project_id = %s AND resource_key = %s ORDER BY risk_score DESC, id
            """,
            (pid, key),
        )
        findings = [{**f, "id": str(f["id"])} for f in cur.fetchall()]
        cur.execute(
            """
            SELECT x.id, x.resource FROM fixes x JOIN findings f ON f.id = x.finding_id
            WHERE x.project_id = %s AND f.resource_key = %s ORDER BY x.created_at DESC, x.id
            """,
            (pid, key),
        )
        code = [{"fix_id": str(r["id"]), "address": r["resource"]} for r in cur.fetchall()]
        now = utc_now()
        return {
            "resource_key": key,
            "name": str(rec.get("name") or rec.get("aws_id") or key),
            "service": str(rec.get("service", "")),
            "resource_type": str(rec.get("resource_type", "")),
            "region": str(snap["region"]),
            "snapshot_id": str(snap["id"]),
            "captured_at": _iso(snap["captured_at"]),
            "in_newest_scan": str(snap["id"]) == newest[(snap["account_hash"], snap["region"])],
            "attributes": rec.get("attributes") or {},
            "tags": rec.get("tags"),
            "findings": findings,
            "impact": compute_impact(build_graph(payload), key, snapshot=payload, now=now),
            "changes": changes[:100],
            "cost": cost,
            "code": code,
        }

    @app.get(project + "/resource")
    def resource(
        project_id: str,
        key: str = Query(min_length=1, max_length=600),
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            return _resource(cur, pid, key)

    @app.get(project + "/findings/{finding_id}/page")
    def finding_page(
        project_id: str, finding_id: str, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        """What the page of a finding shows beside the finding itself."""
        pid, fid = _parse_uuid(project_id), _parse_uuid(finding_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            cur.execute(
                "SELECT resource_key, rule, cause, required_reads FROM findings "
                "WHERE project_id = %s AND id = %s",
                (pid, fid),
            )
            found = cur.fetchone()
            if found is None:
                raise _missing()
            snapshots = ai_facts.latest_snapshots(cur, pid)
            evidence = None
            for snap in snapshots:
                rec = _record(snap["payload"], found["resource_key"])
                if rec is not None:
                    coverage = snap["coverage"] or {}
                    evidence = {
                        "captured_at": _iso(snap["captured_at"]),
                        "attributes": rec.get("attributes") or {},
                        "reads": {
                            name: coverage.get(name, "not_asked")
                            for name in found["required_reads"] or []
                        },
                    }
                    break
            cur.execute(
                """
                SELECT c.name, c.kind, t.external_id, t.url FROM connection_tickets t
                JOIN connections c ON c.id = t.connection_id
                WHERE t.project_id = %s AND t.finding_id = %s ORDER BY t.created_at, c.name
                """,
                (pid, fid),
            )
            tickets = cur.fetchall()
            cur.execute(
                "SELECT id, resource, state FROM fixes WHERE project_id = %s AND finding_id = %s "
                "ORDER BY created_at DESC, id",
                (pid, fid),
            )
            fixes = [{**r, "id": str(r["id"])} for r in cur.fetchall()]
            actions = [
                word
                for word, right in (
                    ("accept", "triage"),
                    ("register_fix", "write_ops"),
                    ("decide_fix", "decide"),
                )
                if _may(cur, principal, pid, right)
            ]
        return {
            "resource_key": found["resource_key"],
            "explanation": (
                f"The scan found: {found['cause']}. Rule {found['rule']} says that this is a "
                "problem. The program wrote this text; no AI was asked."
            ),
            "evidence": evidence,
            "tickets": tickets,
            "fixes": fixes,
            "actions": actions,
        }

    @app.get(project + "/fixes/{fix_id}/page")
    def fix_page(
        project_id: str, fix_id: str, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        """Decisions, the exact change, what else is touched and the line of proof of one fix."""
        pid, xid = _parse_uuid(project_id), _parse_uuid(fix_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            cur.execute(
                """
                SELECT x.*, f.resource_key, f.first_seen_at, r.payload AS run,
                  r.status AS check_status,
                  r.created_at AS checked_at
                FROM fixes x
                LEFT JOIN findings f ON f.id = x.finding_id
                LEFT JOIN runs r ON r.id = x.check_run_id
                WHERE x.project_id = %s AND x.id = %s
                """,
                (pid, xid),
            )
            fix = cur.fetchone()
            if fix is None:
                raise _missing()
            # Row security shows only the people who share a project with this person.
            cur.execute("SELECT id, display_name FROM users")
            names = {str(r["id"]): r["display_name"] for r in cur.fetchall()}

            def who(user: Any) -> str:
                if user is None:
                    return "the program"
                return names.get(str(user), "a person who is not a member now")

            cur.execute(
                "SELECT user_id, comment, ended, created_at FROM fix_approvals "
                "WHERE project_id = %s AND fix_id = %s ORDER BY seq",
                (pid, xid),
            )
            approvals = cur.fetchall()
            earlier = _earlier_versions(cur, pid, fix)
            may_audit = _may(cur, principal, pid, "audit")
            events: list[dict[str, Any]] = []
            chain = "not_checked"
            if may_audit:
                cur.execute(
                    "SELECT actor_id, action, created_at FROM audit_events "
                    "WHERE project_id = %s AND target_id = %s ORDER BY seq",
                    (pid, str(xid)),
                )
                events = cur.fetchall()
                chain = "right" if verify_audit_chain(cur, pid) else "broken"
            seen_again = None
            if fix["finding_id"] and fix["merged_at"]:
                cur.execute(
                    "SELECT created_at FROM finding_events WHERE project_id = %s "
                    "AND finding_id = %s AND to_state = 'fixed' AND created_at >= %s "
                    "ORDER BY seq LIMIT 1",
                    (pid, fix["finding_id"], fix["merged_at"]),
                )
                row = cur.fetchone()
                seen_again = row["created_at"] if row else None
            impact = None
            if fix["resource_key"]:
                for snap in ai_facts.latest_snapshots(cur, pid):
                    payload = snap["payload"]
                    if _record(payload, fix["resource_key"]) is not None:
                        impact = compute_impact(
                            build_graph(payload),
                            fix["resource_key"],
                            snapshot=payload,
                            now=utc_now(),
                        )
                        break
        line: list[tuple[datetime, str, str]] = []
        if fix["first_seen_at"]:
            line.append((fix["first_seen_at"], "Problem found by a scan", "the program"))
        for version, approved in [*earlier, (fix, approvals)]:
            if version["checked_at"]:
                said = f"Checked: {version['check_status']}"
                line.append((version["checked_at"], said, "the program"))
            line.append((version["created_at"], "Fix registered", who(version["created_by"])))
            line += [(a["created_at"], "Approval given", who(a["user_id"])) for a in approved]
            if version["changes_at"]:
                asker = who(version["changes_by"])
                line.append((version["changes_at"], "Changes asked for", asker))
        if fix["decided_at"]:
            line.append((fix["decided_at"], f"Decision: {fix['state']}", who(fix["approver_id"])))
        if fix["merged_at"]:
            merger = next((e for e in events if e["action"] == "fix.merged"), None)
            by = who(merger["actor_id"]) if merger else "not shown to your role"
            line.append((fix["merged_at"], "Merged and applied", by))
        if seen_again:
            line.append((seen_again, "A later scan no longer finds the problem", "the program"))
        if fix["trusted_at"]:
            line.append((fix["trusted_at"], "Trusted", "the program"))
        run = fix["run"] or {}
        asked = None
        if fix["changes_by"]:
            asked = {"who": who(fix["changes_by"]), "comment": fix["changes_comment"]}
        decided = [(a["user_id"], a["comment"], a["ended"], a["created_at"]) for a in approvals]
        if fix["emergency_at"]:
            said = f"Emergency approval: {fix['emergency_reason']}"
            decided.append((fix["emergency_by"], said, False, fix["emergency_at"]))
        if fix["state"] == "rejected":
            said = f"Rejected: {fix['reason']}"
            decided.append((fix["approver_id"], said, False, fix["decided_at"]))
        return {
            "resource_key": fix["resource_key"],
            "changes": run.get("changes"),
            "impact": impact,
            "decisions": [
                {"who": who(u), "comment": comment, "ended": ended, "at": _iso(at)}
                for u, comment, ended, at in decided
            ],
            "asked_for_changes": asked,
            "passed_to": who(fix["assigned_to"]) if fix["assigned_to"] else None,
            "events": [
                {"action": e["action"], "who": who(e["actor_id"]), "at": _iso(e["created_at"])}
                for e in events
            ],
            "timeline": [{"at": _iso(a), "what": w, "who": p} for a, w, p in line],
            "audit_chain": chain,
        }

    # -- search -----------------------------------------------------------------

    @app.get(project + "/search")
    def search(
        project_id: str,
        q: str = Query(min_length=1, max_length=100),
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        word = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        like = f"%{word}%"
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            latest = [s["id"] for s in ai_facts.latest_snapshots(cur, pid)]
            cur.execute(
                """
                SELECT resource_key, name, aws_id, resource_type, service FROM resources
                WHERE project_id = %s AND snapshot_id = ANY(%s) AND resource_key IS NOT NULL
                  AND (name ILIKE %s OR aws_id ILIKE %s OR resource_type ILIKE %s)
                ORDER BY name, resource_key LIMIT %s
                """,
                (pid, latest, like, like, like, MOST_FOUND),
            )
            resources = cur.fetchall()
            cur.execute(
                """
                SELECT id, rule, resource_key, severity FROM findings
                WHERE project_id = %s AND (rule ILIKE %s OR resource_key ILIKE %s
                  OR cause ILIKE %s OR replace(rule, '_', ' ') ILIKE %s)
                ORDER BY risk_score DESC, id LIMIT %s
                """,
                (pid, like, like, like, like, MOST_FOUND),
            )
            findings = cur.fetchall()
            cur.execute(
                "SELECT id, words FROM guard_rules WHERE project_id = %s AND words ILIKE %s "
                "ORDER BY created_at, id LIMIT %s",
                (pid, like, MOST_FOUND),
            )
            rules = cur.fetchall()
            cur.execute(
                "SELECT id, resource, state FROM fixes WHERE project_id = %s AND "
                "(resource ILIKE %s OR change_kind ILIKE %s) ORDER BY created_at DESC, id LIMIT %s",
                (pid, like, like, MOST_FOUND),
            )
            fixes = cur.fetchall()
        return {
            "resources": resources,
            "findings": [{**r, "id": str(r["id"])} for r in findings],
            "rules": [{**r, "id": str(r["id"])} for r in rules],
            "fixes": [{**r, "id": str(r["id"])} for r in fixes],
        }

    # -- messages ---------------------------------------------------------------

    def _news(cur: Any, principal: Principal) -> list[dict[str, Any]]:
        """The newest events of every project of this person. Row security keeps others out."""
        only = principal.scoped_project_id
        out: list[dict[str, Any]] = []
        for kind, query in (
            (
                "finding",
                """
                SELECT e.id, e.project_id, p.name AS project, e.created_at, f.id AS target,
                  CASE WHEN e.from_state IS NULL THEN 'New problem: '
                       WHEN e.to_state = 'fixed' THEN 'Problem solved: '
                       ELSE 'Problem is back: ' END || f.rule AS text
                FROM finding_events e
                JOIN findings f ON f.id = e.finding_id
                JOIN projects p ON p.id = e.project_id
                WHERE (e.from_state IS NULL OR e.to_state IN ('fixed', 'reopened'))
                  AND csx_is_member(e.project_id)
                  AND (%s::uuid IS NULL OR e.project_id = %s::uuid)
                ORDER BY e.seq DESC LIMIT %s
                """,
            ),
            (
                "fix",
                """
                SELECT x.id, x.project_id, p.name AS project, x.created_at, x.id AS target,
                  'Fix registered: ' || x.resource AS text
                FROM fixes x JOIN projects p ON p.id = x.project_id
                WHERE csx_is_member(x.project_id) AND (%s::uuid IS NULL OR x.project_id = %s::uuid)
                ORDER BY x.created_at DESC, x.id LIMIT %s
                """,
            ),
            (
                "job",
                """
                SELECT j.id, j.project_id, p.name AS project, j.updated_at AS created_at,
                  j.id AS target, 'A job failed: ' || j.kind AS text
                FROM jobs j JOIN projects p ON p.id = j.project_id
                WHERE j.status = 'failed' AND csx_is_member(j.project_id)
                  AND (%s::uuid IS NULL OR j.project_id = %s::uuid)
                ORDER BY j.updated_at DESC, j.id LIMIT %s
                """,
            ),
        ):
            cur.execute(query, (only, only, MOST_NEWS))
            out += [
                {
                    "id": f"{kind}-{r['id']}",
                    "kind": kind,
                    "project_id": str(r["project_id"]),
                    "project": r["project"],
                    "text": r["text"],
                    "target": str(r["target"]),
                    "at": _iso(r["created_at"]),
                }
                for r in cur.fetchall()
            ]
        return sorted(out, key=lambda m: (m["at"], m["id"]), reverse=True)

    @app.get("/v1/messages")
    def messages(principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            items = _news(cur, principal)
            cur.execute("SELECT message_id FROM message_reads")
            read = {r["message_id"] for r in cur.fetchall()}
        for item in items:
            item["read"] = item["id"] in read
        return {"items": items, "unread": sum(1 for i in items if not i["read"])}

    @app.post("/v1/messages/read")
    def mark_messages(
        body: ReadMessagesRequest, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        if principal.read_only:
            raise ApiError(403, "forbidden", "Forbidden")
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            known = {m["id"]: m["project_id"] for m in _news(cur, principal)}
            if any(mid not in known for mid in body.ids):
                raise _missing()
            for mid in body.ids:
                if body.read:
                    cur.execute(
                        "INSERT INTO message_reads (user_id, project_id, message_id) "
                        "VALUES (%s, %s, %s) ON CONFLICT DO NOTHING",
                        (principal.user_id, known[mid], mid),
                    )
                else:
                    cur.execute("DELETE FROM message_reads WHERE message_id = %s", (mid,))
        return {"changed": len(body.ids)}

    # -- own dashboard ----------------------------------------------------------

    @app.get(project + "/dashboard")
    def dashboard(project_id: str, principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            cur.execute("SELECT tiles FROM dashboards WHERE project_id = %s", (pid,))
            row = cur.fetchone()
        return {"tiles": row["tiles"] if row else list(TILES), "all": list(TILES)}

    @app.put(project + "/dashboard")
    def save_dashboard(
        project_id: str, body: TilesRequest, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        if len(set(body.tiles)) != len(body.tiles) or any(t not in TILES for t in body.tiles):
            raise _bad("a tile is unknown or there twice")
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            if principal.read_only:
                raise ApiError(403, "forbidden", "Forbidden")
            cur.execute(
                """
                INSERT INTO dashboards (project_id, user_id, tiles) VALUES (%s, %s, %s::jsonb)
                ON CONFLICT (project_id, user_id) DO UPDATE SET tiles = excluded.tiles
                """,
                (pid, principal.user_id, json.dumps(body.tiles)),
            )
        return {"tiles": body.tiles, "all": list(TILES)}

    # -- notes ------------------------------------------------------------------

    def _subject(cur: Any, pid: str, kind: str, subject: str) -> str:
        if kind == "resource":
            cur.execute(
                "SELECT 1 FROM resources WHERE project_id = %s AND resource_key = %s LIMIT 1",
                (pid, subject),
            )
        else:
            subject = _parse_uuid(subject)
            table = "findings" if kind == "finding" else "fixes"
            cur.execute(f"SELECT 1 FROM {table} WHERE project_id = %s AND id = %s", (pid, subject))
        if cur.fetchone() is None:
            raise _missing()
        return subject

    def _notes(cur: Any, pid: str, user: str, kind: str, subject: str) -> dict[str, Any]:
        cur.execute(
            """
            SELECT n.id, n.author_id, n.body, n.removed, n.created_at, n.updated_at,
              u.display_name
            FROM notes n LEFT JOIN users u ON u.id = n.author_id
            WHERE n.project_id = %s AND n.kind = %s AND n.subject = %s
            ORDER BY n.created_at, n.id
            """,
            (pid, kind, subject),
        )
        rows = cur.fetchall()
        cur.execute(
            "SELECT note_id, body, created_at FROM note_versions WHERE note_id = ANY(%s) "
            "ORDER BY seq",
            ([r["id"] for r in rows],),
        )
        versions: dict[str, list[dict[str, Any]]] = {}
        for v in cur.fetchall():
            versions.setdefault(str(v["note_id"]), []).append(
                {"text": v["body"], "at": _iso(v["created_at"])}
            )
        return {
            "items": [
                {
                    "id": str(r["id"]),
                    "author": r["display_name"] or "a person who has left",
                    "mine": str(r["author_id"]) == user,
                    "text": "" if r["removed"] else r["body"],
                    "removed": r["removed"],
                    "created_at": _iso(r["created_at"]),
                    "history": versions.get(str(r["id"]), []),
                }
                for r in rows
            ]
        }

    @app.get(project + "/notes")
    def notes(
        project_id: str,
        kind: str = Query(pattern="^(finding|resource|fix)$"),
        subject: str = Query(min_length=1, max_length=600),
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            subject = _subject(cur, pid, kind, subject)
            return _notes(cur, pid, principal.user_id, kind, subject)

    def _writer(cur: Any, principal: Principal, pid: str) -> None:
        _require_project_access(cur, principal, pid, action="read")
        if principal.read_only:
            raise ApiError(403, "forbidden", "Forbidden")

    @app.post(project + "/notes", status_code=201)
    def add_note(
        project_id: str, body: NoteRequest, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        text = str(redact_and_scrub(body.text))[:2000]
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _writer(cur, principal, pid)
            subject = _subject(cur, pid, body.kind, body.subject)
            cur.execute(
                "INSERT INTO notes (project_id, kind, subject, author_id, body) "
                "VALUES (%s, %s, %s, %s, %s) RETURNING id",
                (pid, body.kind, subject, principal.user_id, text),
            )
            note = str(cur.fetchone()["id"])
            cur.execute(
                "INSERT INTO note_versions (note_id, project_id, body) VALUES (%s, %s, %s)",
                (note, pid, text),
            )
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action="note.added",
                target_id=note,
            )  # fmt: off
            return _notes(cur, pid, principal.user_id, body.kind, subject)

    def _change_note(principal: Principal, pid: str, nid: str, text: str | None) -> dict[str, Any]:
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _writer(cur, principal, pid)
            cur.execute(
                "SELECT kind, subject, author_id, removed FROM notes "
                "WHERE project_id = %s AND id = %s",
                (pid, nid),
            )
            row = cur.fetchone()
            if row is None:
                raise _missing()
            if str(row["author_id"]) != principal.user_id:
                raise ApiError(403, "forbidden", "Forbidden", "Only its writer can change a note.")
            if row["removed"]:
                raise ApiError(409, "removed", "Conflict", "This note was removed.")
            if text is None:
                cur.execute(
                    "UPDATE notes SET removed = true, updated_at = now() WHERE id = %s", (nid,)
                )
            else:
                cur.execute(
                    "UPDATE notes SET body = %s, updated_at = now() WHERE id = %s", (text, nid)
                )
                cur.execute(
                    "INSERT INTO note_versions (note_id, project_id, body) VALUES (%s, %s, %s)",
                    (nid, pid, text),
                )
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action="note.removed" if text is None else "note.changed",
                target_id=nid,
            )  # fmt: off
            return _notes(cur, pid, principal.user_id, row["kind"], row["subject"])

    @app.patch(project + "/notes/{note_id}")
    def change_note(
        project_id: str,
        note_id: str,
        body: NoteTextRequest,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        text = str(redact_and_scrub(body.text))[:2000]
        return _change_note(principal, _parse_uuid(project_id), _parse_uuid(note_id), text)

    @app.delete(project + "/notes/{note_id}")
    def remove_note(
        project_id: str, note_id: str, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        return _change_note(principal, _parse_uuid(project_id), _parse_uuid(note_id), None)

    # -- reports ----------------------------------------------------------------

    @app.get(project + "/reports/month")
    def report_month(
        project_id: str,
        month: str | None = Query(default=None, pattern=r"^\d{4}-\d{2}$"),
        timezone: str = Query(default="UTC", max_length=64),
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            try:
                return ai_facts.report(cur, pid, month, None, timezone)["months"][0]
            except ValueError as exc:
                raise _bad(str(exc)) from exc

    @app.get(project + "/reports")
    def reports(project_id: str, principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            cur.execute(
                "SELECT id, every, timezone FROM report_plans WHERE project_id = %s "
                "ORDER BY created_at, id",
                (pid,),
            )
            plans = [{**r, "id": str(r["id"])} for r in cur.fetchall()]
            cur.execute(
                """
                SELECT id, every, timezone, period_start, period_end, payload FROM reports
                WHERE project_id = %s ORDER BY period_start DESC, id LIMIT 100
                """,
                (pid,),
            )
            made = cur.fetchall()
        return {
            "plans": plans,
            "items": [
                {
                    "id": str(r["id"]),
                    "every": r["every"],
                    "timezone": r["timezone"],
                    "period_start": _iso(r["period_start"]),
                    "period_end": _iso(r["period_end"]),
                    "payload": r["payload"],
                }
                for r in made
            ],
        }

    @app.post(project + "/report-plans", status_code=201)
    def add_plan(
        project_id: str, body: ReportPlanRequest, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        try:
            ai_facts.zone_of(body.timezone)
        except ValueError as exc:
            raise _bad(str(exc)) from exc
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="write_ops")
            cur.execute("SELECT count(*) AS n FROM report_plans WHERE project_id = %s", (pid,))
            if cur.fetchone()["n"] >= 10:
                raise ApiError(409, "too_many", "Conflict", "A project has at most 10 plans.")
            cur.execute(
                "INSERT INTO report_plans (project_id, every, timezone, created_by) "
                "VALUES (%s, %s, %s, %s) RETURNING id",
                (pid, body.every, body.timezone, principal.user_id),
            )
            plan = str(cur.fetchone()["id"])
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action="report.planned",
                target_id=plan,
            )  # fmt: off
        return {"id": plan, "every": body.every, "timezone": body.timezone}

    @app.delete(project + "/report-plans/{plan_id}", status_code=204)
    def remove_plan(
        project_id: str, plan_id: str, principal: Principal = Depends(get_principal)
    ) -> Response:
        pid, plan = _parse_uuid(project_id), _parse_uuid(plan_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="write_ops")
            cur.execute("DELETE FROM report_plans WHERE project_id = %s AND id = %s", (pid, plan))
            if cur.rowcount == 0:
                raise _missing()
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action="report.plan_removed",
                target_id=plan,
            )  # fmt: off
        return Response(status_code=204)


__all__ = ["TILES", "add_web_routes", "timedelta"]
