"""Status, incidents, help in an incident, retention and the data of an organisation (Phase 26).

Nothing here touches AWS.
"""

# ruff: noqa: B008

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Final

import psycopg
from fastapi import Depends, FastAPI, Response

from cloudspartanx.clock import utc_now
from cloudspartanx_api import ai_facts, observe
from cloudspartanx_api.auth import Principal
from cloudspartanx_api.config import LARGE_EXPORT_ROWS
from cloudspartanx_api.db import append_audit_event, connect, tx_lock, user_tx
from cloudspartanx_api.schemas import (
    DeleteOrganisationRequest,
    IncidentActionRequest,
    IncidentStateRequest,
    RetentionRequest,
    RetentionRunRequest,
    redact_and_scrub,
)

_NEXT: Final = {
    "open": ("contained", "solved"),
    "contained": ("open", "solved"),
    "solved": ("reviewed", "open"),
    "reviewed": (),
}
LATE_SECONDS: Final = 900  # waiting longer than this is "delayed"
# What each action does, in the words the person reads before saying yes.
ACTIONS: Final = {
    "end_tokens": "All tokens of this person stop working. This cannot be taken back.",
    "pause_connection": "Nothing more is sent over this connection until it is resumed.",
    "resume_connection": "The connection sends again.",
    "ai_off": "No AI is asked in this project until it is switched on again.",
    "ai_on": "AI may be asked in this project again.",
    "stop_approvals": "Nobody can approve a change in this project until approvals are allowed.",
    "allow_approvals": "Changes can be approved again.",
}


def _iso(value: datetime | None) -> str | None:
    return value.astimezone(UTC).isoformat() if value else None


def add_watch_routes(
    app: FastAPI, get_principal: Callable[..., Principal], require_db: Callable[[], str]
) -> None:
    from cloudspartanx_api.app import ApiError, _parse_uuid, _require_project_access

    project = "/v1/projects/{project_id}"

    def _missing() -> ApiError:
        return ApiError(404, "not_found", "Not found")

    def _shown(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "kind": row["kind"],
            "title": row["title"],
            "severity": row["severity"],
            "state": row["state"],
            "assignee": str(row["assignee"]) if row["assignee"] else None,
            "evidence": row["evidence"],
            "result": row["result"],
            "created_at": _iso(row["created_at"]),
            "updated_at": _iso(row["updated_at"]),
        }

    def _incident(cur: Any, pid: str, iid: str) -> dict[str, Any]:
        cur.execute("SELECT * FROM incidents WHERE project_id = %s AND id = %s", (pid, iid))
        row = cur.fetchone()
        if row is None:
            raise _missing()
        cur.execute("SELECT id, display_name FROM users")
        names = {str(r["id"]): r["display_name"] for r in cur.fetchall()}
        cur.execute(
            "SELECT what, who, created_at FROM incident_events WHERE incident_id = %s "
            "ORDER BY created_at, seq",
            (iid,),
        )
        timeline = [
            {
                "what": e["what"],
                "who": names.get(str(e["who"]), "a former member") if e["who"] else "the program",
                "at": _iso(e["created_at"]),
            }
            for e in cur.fetchall()
        ]
        shown = _shown(row)
        person = names.get(shown["assignee"] or "", "not known")
        return {**shown, "person": person, "timeline": timeline}

    def _say(cur: Any, pid: str, iid: str, user: str, what: str) -> None:
        cur.execute(
            "INSERT INTO incident_events (incident_id, project_id, what, who) "
            "VALUES (%s, %s, %s, %s)",
            (iid, pid, what[:600], user),
        )

    # -- is everything working? ------------------------------------------------

    @app.get(project + "/status")
    def status(project_id: str, principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        """Do the parts work, how fresh is the data, which alerts are open. No inner details."""
        pid = _parse_uuid(project_id)
        now = utc_now()
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            cur.execute(
                "SELECT min(created_at) AS oldest FROM jobs WHERE project_id = %s "
                "AND status IN ('queued', 'running')",
                (pid,),
            )
            oldest = cur.fetchone()["oldest"]
            cur.execute(
                "SELECT min(created_at) AS oldest FROM connection_deliveries "
                "WHERE project_id = %s AND status = 'waiting' AND attempts > 0",
                (pid,),
            )
            failing = cur.fetchone()["oldest"]
            data = [
                {
                    "region": s["region"],
                    "captured_at": _iso(s["captured_at"]),
                    "state": ai_facts.snapshot_freshness(s["payload"], now=now),
                }
                for s in ai_facts.latest_snapshots(cur, pid)
            ]
            cur.execute(
                "SELECT severity, title, created_at FROM incidents WHERE project_id = %s "
                "AND state IN ('open', 'contained') ORDER BY created_at, id",
                (pid,),
            )
            alerts = [
                {"severity": r["severity"], "title": r["title"], "since": _iso(r["created_at"])}
                for r in cur.fetchall()
            ]
            cur.execute("SELECT 1 FROM approval_stops WHERE project_id = %s", (pid,))
            stopped = cur.fetchone() is not None

        def part(since: datetime | None) -> str:
            late = since is not None and (now - since).total_seconds() > LATE_SECONDS
            return "delayed" if late else "working"

        return {
            "parts": {
                "api": "working",
                "database": "working",
                "background_jobs": part(oldest),
                "messages": part(failing),
            },
            "data": data,
            "alerts": alerts,
            "approvals_stopped": stopped,
        }

    # -- incidents -------------------------------------------------------------

    @app.get(project + "/incidents")
    def incidents(project_id: str, principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="audit")
            cur.execute(
                "SELECT * FROM incidents WHERE project_id = %s ORDER BY created_at DESC, id", (pid,)
            )
            return {"items": [_shown(r) for r in cur.fetchall()]}

    @app.get(project + "/incidents/{incident_id}")
    def incident(
        project_id: str, incident_id: str, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        pid, iid = _parse_uuid(project_id), _parse_uuid(incident_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="audit")
            return _incident(cur, pid, iid)

    @app.post(project + "/incidents/{incident_id}/state")
    def move(
        project_id: str,
        incident_id: str,
        body: IncidentStateRequest,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid, iid = _parse_uuid(project_id), _parse_uuid(incident_id)
        result = str(redact_and_scrub(body.result)).strip()[:2000]
        note = str(redact_and_scrub(body.note)).strip()[:500]
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="admin")
            tx_lock(cur, "incident", iid)
            current = _incident(cur, pid, iid)
            if body.state not in _NEXT[current["state"]]:
                raise ApiError(
                    409,
                    "wrong_state",
                    "Conflict",
                    f"An incident that is {current['state']} does not become {body.state}.",
                )
            if body.state in ("solved", "reviewed") and not (result or current["result"]):
                raise ApiError(
                    422, "validation_error", "Validation failed", "Closing needs a result."
                )
            try:
                cur.execute(
                    "UPDATE incidents SET state = %s, result = %s, assignee = %s, "
                    "updated_at = clock_timestamp() WHERE id = %s",
                    (body.state, result or current["result"], principal.user_id, iid),
                )
            except psycopg.errors.UniqueViolation as exc:
                raise ApiError(
                    409, "newer_open", "Conflict", "A newer incident of this problem is open."
                ) from exc
            words = f"Now {body.state}" + (f": {note or result}" if note or result else "")
            _say(cur, pid, iid, principal.user_id, words)
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action="incident.moved",
                target_id=iid,
            )
            return _incident(cur, pid, iid)

    @app.post(project + "/incidents/{incident_id}/actions")
    def act(
        project_id: str,
        incident_id: str,
        body: IncidentActionRequest,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        """One step of help. It asks again: ``confirm`` must repeat the name of the action."""
        pid, iid = _parse_uuid(project_id), _parse_uuid(incident_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="admin")
            _incident(cur, pid, iid)
            if body.confirm != body.action:
                raise ApiError(
                    409,
                    "confirm_needed",
                    "Please confirm",
                    f"{ACTIONS[body.action]} Send confirm: {body.action} to do it.",
                )
            done = _do(cur, principal, pid, body.action, body.target)
            _say(cur, pid, iid, principal.user_id, done)
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action=f"incident.{body.action}",
                target_id=body.target or iid,
            )
            return _incident(cur, pid, iid)

    def _do(cur: Any, principal: Principal, pid: str, action: str, target: str) -> str:
        if action == "end_tokens":
            cur.execute("SELECT csx_end_tokens(%s, %s) AS n", (pid, _parse_uuid(target)))
            ended = cur.fetchone()["n"]
            if ended is None:
                raise ApiError(
                    404,
                    "not_found",
                    "Not found",
                    "No such person has done anything in this project.",
                )
            return f"Ended {ended} tokens of a person"
        if action in ("pause_connection", "resume_connection"):
            cid = _parse_uuid(target)
            cur.execute(
                "UPDATE connections SET paused = %s WHERE project_id = %s AND id = %s "
                "AND removed_at IS NULL",
                (action == "pause_connection", pid, cid),
            )
            if cur.rowcount == 0:
                raise _missing()
            return f"{'Paused' if action == 'pause_connection' else 'Resumed'} a connection"
        if action == "ai_off":
            cur.execute(
                "INSERT INTO ai_switches (project_id, task, changed_by) VALUES (%s, '*', %s) "
                "ON CONFLICT (project_id, task) DO NOTHING",
                (pid, principal.user_id),
            )
            cur.execute("SELECT csx_ai_stop(%s, '*')", (pid,))
            return "Switched AI off"
        if action == "ai_on":
            cur.execute("DELETE FROM ai_switches WHERE project_id = %s AND task = '*'", (pid,))
            return "Switched AI on"
        if action == "stop_approvals":
            cur.execute(
                "INSERT INTO approval_stops (project_id, stopped_by) VALUES (%s, %s) "
                "ON CONFLICT (project_id) DO NOTHING",
                (pid, principal.user_id),
            )
            return "Stopped approvals"
        cur.execute("DELETE FROM approval_stops WHERE project_id = %s", (pid,))
        return "Allowed approvals again"

    # -- how long data is kept ---------------------------------------------------

    def _rules(cur: Any, pid: str) -> dict[str, Any]:
        cur.execute("SELECT kind, days FROM retention_rules WHERE project_id = %s", (pid,))
        return {"days": {r["kind"]: r["days"] for r in cur.fetchall()}}

    @app.get(project + "/retention")
    def retention(project_id: str, principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            return _rules(cur, pid)

    @app.put(project + "/retention")
    def set_retention(
        project_id: str, body: RetentionRequest, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        for kind, days in body.days.items():
            least = 365 if kind == "audit" else 1
            if days is not None and not least <= days <= 3650:
                raise ApiError(
                    422,
                    "validation_error",
                    "Validation failed",
                    f"{kind} is kept at least {least} and at most 3650 days.",
                )
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="admin")
            for kind, days in sorted(body.days.items()):
                if days is None:
                    cur.execute(
                        "DELETE FROM retention_rules WHERE project_id = %s AND kind = %s",
                        (pid, kind),
                    )
                    continue
                cur.execute(
                    "INSERT INTO retention_rules (project_id, kind, days) VALUES (%s, %s, %s) "
                    "ON CONFLICT (project_id, kind) DO UPDATE SET days = excluded.days",
                    (pid, kind, days),
                )
            append_audit_event(
                cur, project_id=pid, actor_id=principal.user_id, action="retention.rules"
            )
            return _rules(cur, pid)

    @app.post(project + "/retention/run")
    def run_retention(
        project_id: str, body: RetentionRunRequest, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="admin")
            tx_lock(cur, "snapshots", pid)
            cur.execute("SELECT * FROM csx_retention(%s, %s)", (pid, body.trial))
            rows = cur.fetchall()
            held = any(r["held"] for r in rows)
            if not body.trial and not held:
                append_audit_event(
                    cur, project_id=pid, actor_id=principal.user_id, action="retention.removed"
                )
        return {
            "trial": body.trial,
            "held": held,
            "held_why": "An incident is open, so nothing is removed." if held else "",
            "rows": {r["kind"]: r["rows_count"] for r in rows},
        }

    # -- the data of an organisation ----------------------------------------------

    def _owner(cur: Any, principal: Principal, oid: str) -> None:
        if principal.limited:
            raise ApiError(403, "forbidden", "Forbidden")
        cur.execute("SELECT csx_org_visible(%s) AS seen, csx_org_admin(%s) AS admin", (oid, oid))
        row = cur.fetchone()
        if not row["seen"]:
            raise _missing()
        if not row["admin"]:
            raise ApiError(403, "forbidden", "Forbidden")

    @app.get("/v1/organisations/{organisation_id}/export")
    def export(organisation_id: str, principal: Principal = Depends(get_principal)) -> Response:
        oid = _parse_uuid(organisation_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _owner(cur, principal, oid)
            cur.execute("SELECT kind, item FROM csx_export_organisation(%s)", (oid,))
            tables: dict[str, list[str]] = {}
            total = 0
            for row in cur:
                tables.setdefault(row["kind"], []).append(
                    json.dumps(row["item"], sort_keys=True, ensure_ascii=False)
                )
                total += 1
            append_audit_event(
                cur, project_id=None, actor_id=principal.user_id, action="organisation.exported"
            )
            if total > LARGE_EXPORT_ROWS:
                cur.execute(
                    "SELECT id FROM projects WHERE organisation_id = %s "
                    "ORDER BY created_at LIMIT 1",
                    (oid,),
                )
                first = cur.fetchone()
                cur.execute(
                    "SELECT csx_security_event('large_export', %s, %s, %s)",
                    (first["id"] if first else None, principal.user_id, observe.ref(oid)),
                )
        files = {
            f"{name}.jsonl": ("\n".join(sorted(rows)) + "\n").encode("utf-8")
            for name, rows in tables.items()
        }
        sums = "".join(
            f"{hashlib.sha256(files[name]).hexdigest()}  {name}\n" for name in sorted(files)
        )
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
            for name in sorted(files):
                archive.writestr(name, files[name])
            archive.writestr("SHA256SUMS", sums)
        return Response(
            out.getvalue(),
            media_type="application/zip",
            headers={"Content-Disposition": 'attachment; filename="organisation.zip"'},
        )

    @app.delete("/v1/organisations/{organisation_id}", status_code=204)
    def delete_organisation(
        organisation_id: str,
        body: DeleteOrganisationRequest,
        principal: Principal = Depends(get_principal),
    ) -> Response:
        oid = _parse_uuid(organisation_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _owner(cur, principal, oid)
            cur.execute("SELECT name FROM organisations WHERE id = %s", (oid,))
            if cur.fetchone()["name"] != body.name:
                raise ApiError(
                    422,
                    "validation_error",
                    "Validation failed",
                    "Type the name of the organisation exactly.",
                )
            cur.execute("SELECT csx_purge_organisation(%s)", (oid,))
            append_audit_event(
                cur, project_id=None, actor_id=principal.user_id, action="organisation.deleted"
            )
        return Response(status_code=204)
