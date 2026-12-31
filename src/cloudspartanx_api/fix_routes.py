"""API for fixes: register, decide, check before use, and prove after the merge (Phase 12)."""

# ruff: noqa: B008

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import psycopg
from fastapi import Depends, FastAPI, Query

from cloudspartanx.approval import (
    FixApprovalRecord,
    compute_fix_version,
    decide_approval,
    is_fix_trusted,
    verify_before_use,
)
from cloudspartanx.drift_state import RULE_CHANGED, RULE_MISSING, RULE_UNMANAGED
from cloudspartanx.guard_rules import RULE_PREFIX
from cloudspartanx_api.auth import Principal
from cloudspartanx_api.config import DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT, approval_days
from cloudspartanx_api.db import append_audit_event, connect, tx_lock, user_tx
from cloudspartanx_api.schemas import (
    DecideFixRequest,
    RegisterFixRequest,
    VerifyFixRequest,
    redact_and_scrub,
)

_SELECT = """
    SELECT x.*, r.source AS check_source, r.status AS check_status
    FROM fixes x LEFT JOIN runs r ON r.id = x.check_run_id
"""
_DRIFT_RULES = frozenset({RULE_CHANGED, RULE_MISSING, RULE_UNMANAGED})
_MAX_NAMES = 20


def version_of(
    *, before: str, after: str, other: str, resource: str, kind: str, pr_url: str, run_id: str
) -> str:
    """The version covers the code, the files next to it, the pull request and the check."""
    return compute_fix_version(
        before_hash=before,
        after_hash=f"{after}:{other}",
        resource=resource,
        change_kind=kind,
        pr_url=pr_url,
        server_check_id=run_id,
    )


def add_message(
    cur: psycopg.Cursor[Any], pid: str, kind: str, payload: dict[str, Any], names: list[str]
) -> None:
    """Keep a message for the webhook process. Names are sent only if a setting allows it."""
    cur.execute(
        """
        INSERT INTO outbox_events (project_id, kind, payload, names)
        VALUES (%s, %s, %s::jsonb, %s::jsonb)
        """,
        (pid, kind, json.dumps(payload), json.dumps(names[:_MAX_NAMES])),
    )


def messages_for_findings(
    cur: psycopg.Cursor[Any], pid: str, opened: list[tuple[str, str, str]]
) -> None:
    """One message for each kind of news in a scan. ``opened`` is (rule, severity, resource)."""
    groups: dict[str, list[tuple[str, str]]] = {}
    for rule, severity, resource in opened:
        if rule.startswith(RULE_PREFIX):
            kind = "guard_rule.broken"
        elif rule in _DRIFT_RULES:
            kind = "drift.found"
        elif severity in ("Critical", "High"):
            kind = "finding.serious"
        else:
            continue
        groups.setdefault(kind, []).append((severity, resource))
    for kind, found in sorted(groups.items()):
        worst = next(
            (s for s in ("Critical", "High", "Medium", "Low") if s in {f[0] for f in found}), ""
        )
        names = sorted({f[1] for f in found})
        add_message(cur, pid, kind, {"count": len(found), "highest_severity": worst}, names)


def end_approvals_of(cur: psycopg.Cursor[Any], pid: str, user_id: str) -> None:
    """Someone lost the role or left. Their approvals end."""
    cur.execute(
        """
        UPDATE fixes SET state = 'expired', note = 'the approver has no such role any more'
        WHERE project_id = %s AND approver_id = %s AND state = 'approved'
        """,
        (pid, user_id),
    )


def _repair_state(
    cur: psycopg.Cursor[Any], pid: str, finding: str, state: str, event: str, user_id: str
) -> None:
    """Move a finding into repair, or back to open, and write it into its history."""
    before = ("open", "reopened", "acknowledged") if state == "in_repair" else ("in_repair",)
    cur.execute(
        "SELECT state FROM findings WHERE project_id = %s AND id = %s FOR UPDATE", (pid, finding)
    )
    row = cur.fetchone()
    if row is None or row["state"] not in before:
        return
    cur.execute(
        "UPDATE findings SET state = %s, updated_at = now() WHERE id = %s", (state, finding)
    )
    cur.execute(
        """
        INSERT INTO finding_events
          (project_id, finding_id, event_type, from_state, to_state, reason, actor_id)
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        """,
        (pid, finding, event, row["state"], state, event.replace("_", " "), user_id),
    )


def prove_after_merge(
    cur: psycopg.Cursor[Any],
    pid: str,
    *,
    account_hash: str,
    captured_at: datetime,
    complete: bool,
    coverage: dict[str, str],
) -> None:
    """After a scan: is a merged fix Trusted now? Only a complete, later scan can say yes."""
    cur.execute(
        """
        SELECT x.id, x.merged_at, f.state AS finding_state, f.required_reads,
          EXISTS (
            SELECT 1 FROM findings n WHERE n.project_id = x.project_id
              AND n.id <> f.id
              AND n.state IN ('open', 'reopened', 'acknowledged', 'in_repair')
              AND (n.first_seen_at > x.merged_at OR EXISTS (
                SELECT 1 FROM finding_events e WHERE e.finding_id = n.id
                  AND e.to_state = 'reopened' AND e.created_at > x.merged_at))
          ) AS new_problems
        FROM fixes x JOIN findings f ON f.id = x.finding_id
        WHERE x.project_id = %s AND x.merged_at IS NOT NULL AND x.trusted_at IS NULL
          AND starts_with(f.resource_key, %s)
        """,
        (pid, f"aws:{account_hash.lower()}:"),
    )
    for row in cur.fetchall():
        read = all(coverage.get(r) == "complete" for r in row["required_reads"] or ["none"])
        gone = row["finding_state"] == "fixed" and read
        trusted, why = is_fix_trusted(
            merged=True,
            post_merge_snapshot_complete=complete,
            post_merge_scan_time=captured_at,
            merged_at=row["merged_at"],
            problem_still_present=not gone,
            new_problems_introduced=bool(row["new_problems"]),
        )
        cur.execute(
            "UPDATE fixes SET trusted_at = %s, trust_note = %s WHERE id = %s",
            (captured_at if trusted else None, why, row["id"]),
        )


def _state_now(row: dict[str, Any]) -> str:
    ended = row["expires_at"] is not None and row["expires_at"] <= datetime.now(UTC)
    return "expired" if row["state"] == "approved" and ended else str(row["state"])


def _record(row: dict[str, Any]) -> FixApprovalRecord:
    return FixApprovalRecord(
        version_hash=row["version_hash"],
        before_hash=row["before_hash"],
        after_hash=row["after_hash"],
        author_id=str(row["created_by"] or ""),
        check_source=str(row["check_source"] or ""),
        check_status=str(row["check_status"] or ""),
        state=_state_now(row),
        approver_id=str(row["approver_id"]) if row["approver_id"] else None,
        reason=row["reason"],
        decided_at=row["decided_at"],
        expires_at=row["expires_at"],
        self_approved=row["self_approved"],
        note=row["note"],
    )


def _shown(row: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {
        k: row[k]
        for k in (
            "before_hash",
            "after_hash",
            "other_hash",
            "resource",
            "change_kind",
            "pr_url",
            "version_hash",
            "reason",
            "note",
            "self_approved",
            "check_status",
            "trust_note",
        )
    }
    for k in ("id", "check_run_id", "finding_id", "created_by", "approver_id"):
        out[k] = str(row[k]) if row[k] else None
    for k in ("created_at", "decided_at", "expires_at", "merged_at", "trusted_at"):
        out[k] = row[k].isoformat() if row[k] else None
    out["state"] = _state_now(row)
    out["trusted"] = row["trusted_at"] is not None
    return out


def add_fix_routes(
    app: FastAPI, get_principal: Callable[..., Principal], require_db: Callable[[], str]
) -> None:
    from cloudspartanx_api.app import (
        ApiError,
        _decode_cursor,
        _encode_cursor,
        _get_member_role,
        _parse_uuid,
        _require_project_access,
    )

    def _one(cur: psycopg.Cursor[Any], pid: str, fid: str, *, lock: bool = False) -> dict[str, Any]:
        if lock:
            cur.execute(
                "SELECT id FROM fixes WHERE project_id = %s AND id = %s FOR UPDATE", (pid, fid)
            )
        cur.execute(f"{_SELECT} WHERE x.project_id = %s AND x.id = %s", (pid, fid))
        row = cur.fetchone()
        if row is None:
            raise ApiError(404, "not_found", "Not found")
        return row

    @app.post("/v1/projects/{project_id}/fixes", status_code=201)
    def register_fix(
        project_id: str, body: RegisterFixRequest, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        """Register a change for approval. It needs a server check with a Pass of this code."""
        pid = _parse_uuid(project_id)
        job = _parse_uuid(body.job_id)
        finding = _parse_uuid(body.finding_id) if body.finding_id else None
        resource = str(redact_and_scrub(body.resource))
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="write_ops")
            tx_lock(cur, "fixes", pid)
            cur.execute(
                """
                SELECT id, status, old_hash, new_hash FROM runs
                WHERE project_id = %s AND job_id = %s AND source = 'server_check'
                """,
                (pid, job),
            )
            run = cur.fetchone()
            if run is None:
                raise ApiError(409, "no_server_check", "Conflict", "This check is not finished.")
            if (run["old_hash"], run["new_hash"]) != (body.before_hash, body.after_hash):
                raise ApiError(409, "other_code", "Conflict", "The server checked other code.")
            if run["status"] != "pass":
                raise ApiError(409, "check_not_passed", "Conflict", "Only a Pass can be approved.")
            if finding is not None:
                cur.execute(
                    "SELECT 1 FROM findings WHERE project_id = %s AND id = %s", (pid, finding)
                )
                if cur.fetchone() is None:
                    raise ApiError(404, "not_found", "Not found", "Unknown finding.")
            version = version_of(
                before=body.before_hash,
                after=body.after_hash,
                other=body.other_hash,
                resource=resource,
                kind=body.change_kind,
                pr_url=body.pr_url,
                run_id=str(run["id"]),
            )
            cur.execute(
                """
                UPDATE fixes SET state = 'replaced', note = 'a newer version was registered'
                WHERE project_id = %s AND resource = %s AND state IN ('waiting', 'approved')
                """,
                (pid, resource),
            )
            cur.execute(
                """
                INSERT INTO fixes (project_id, before_hash, after_hash, other_hash, resource,
                  change_kind, pr_url, check_run_id, finding_id, version_hash, created_by)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id
                """,
                (
                    pid,
                    body.before_hash,
                    body.after_hash,
                    body.other_hash,
                    resource,
                    body.change_kind,
                    body.pr_url,
                    run["id"],
                    finding,
                    version,
                    principal.user_id,
                ),
            )
            created = cur.fetchone()
            assert created is not None
            fid = str(created["id"])
            if finding is not None:
                _repair_state(cur, pid, finding, "in_repair", "fix_registered", principal.user_id)
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action="fix.registered",
                target_id=fid,
            )
            add_message(cur, pid, "fix.waiting", {"fix_id": fid}, [resource])
            return _shown(_one(cur, pid, fid))

    @app.get("/v1/projects/{project_id}/fixes")
    def list_fixes(
        project_id: str,
        limit: int = Query(default=DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
        cursor: str | None = Query(default=None),
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        after = _decode_cursor(cursor)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            older = "AND (x.created_at, x.id) < (%s, %s)" if after else ""
            cur.execute(
                f"""{_SELECT} WHERE x.project_id = %s {older}
                ORDER BY x.created_at DESC, x.id DESC LIMIT %s""",
                (pid, *(after or ()), limit + 1),
            )
            rows = cur.fetchall()
        more = rows[limit - 1] if len(rows) > limit else None
        return {
            "items": [_shown(r) for r in rows[:limit]],
            "next_cursor": _encode_cursor(more["created_at"], str(more["id"])) if more else None,
        }

    @app.get("/v1/projects/{project_id}/fixes/{fix_id}")
    def get_fix(
        project_id: str, fix_id: str, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        pid, fid = _parse_uuid(project_id), _parse_uuid(fix_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            return _shown(_one(cur, pid, fid))

    @app.post("/v1/projects/{project_id}/fixes/{fix_id}/decision")
    def decide_fix(
        project_id: str,
        fix_id: str,
        body: DecideFixRequest,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        """Approve or reject the version that the person looked at."""
        pid, fid = _parse_uuid(project_id), _parse_uuid(fix_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            tx_lock(cur, "members", pid)  # nobody joins or loses a role while this is decided
            role = _require_project_access(cur, principal, pid, action="write_ops")
            row = _one(cur, pid, fid, lock=True)
            if row["version_hash"] != body.version_hash:
                raise ApiError(409, "other_version", "Conflict", "This is not the version you saw.")
            if row["created_by"] is None and body.decision == "approved":
                raise ApiError(409, "no_author", "Conflict", "Its author has left. Register again.")
            cur.execute("SELECT count(*) AS n FROM members WHERE project_id = %s", (pid,))
            count = cur.fetchone()
            assert count is not None
            try:
                new = decide_approval(
                    _record(row),
                    actor_id=principal.user_id,
                    actor_role=role,
                    decision=body.decision,
                    reason=str(redact_and_scrub(body.reason)),
                    member_count=int(count["n"]),
                    now=datetime.now(UTC),
                    ttl_days=approval_days(),
                )
            except PermissionError as exc:
                raise ApiError(403, "forbidden", "Forbidden", str(exc)) from exc
            except ValueError as exc:
                raise ApiError(409, "conflict", "Conflict", str(exc)) from exc
            cur.execute(
                """
                UPDATE fixes SET state = %s, approver_id = %s, reason = %s, note = %s,
                  self_approved = %s, decided_at = %s, expires_at = %s
                WHERE id = %s
                """,
                (
                    new.state,
                    principal.user_id,
                    new.reason,
                    new.note,
                    new.self_approved,
                    new.decided_at,
                    new.expires_at,
                    fid,
                ),
            )
            if new.state == "rejected" and row["finding_id"] is not None:
                finding = str(row["finding_id"])
                _repair_state(cur, pid, finding, "open", "fix_refused", principal.user_id)
            alone = "_by_same_person" if new.self_approved else ""
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action=f"fix.{new.state}{alone}",
                target_id=fid,
            )
            add_message(cur, pid, f"fix.{new.state}", {"fix_id": fid}, [row["resource"]])
            return _shown(_one(cur, pid, fid))

    @app.post("/v1/projects/{project_id}/fixes/{fix_id}/verify")
    def verify_fix(
        project_id: str,
        fix_id: str,
        body: VerifyFixRequest,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        """May exactly this code be used now? It changes nothing."""
        pid, fid = _parse_uuid(project_id), _parse_uuid(fix_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            row = _one(cur, pid, fid)
            approver = str(row["approver_id"]) if row["approver_id"] else None
            role = _get_member_role(cur, pid, approver) if approver else None
            now_version = version_of(
                before=body.before_hash,
                after=body.after_hash,
                other=body.other_hash,
                resource=row["resource"],
                kind=row["change_kind"],
                pr_url=row["pr_url"],
                run_id=str(row["check_run_id"] or ""),
            )
        ok, reason = verify_before_use(
            _record(row),
            current_version_hash=now_version,
            approver_still_authorized=role in ("owner", "approver"),
            now=datetime.now(UTC),
        )
        return {"ok": ok, "reason": reason, "version_hash": row["version_hash"]}

    @app.post("/v1/projects/{project_id}/fixes/{fix_id}/merged")
    def mark_merged(
        project_id: str, fix_id: str, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        """Say that the change is merged and applied. The next complete scan can prove it."""
        pid, fid = _parse_uuid(project_id), _parse_uuid(fix_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="write_ops")
            row = _one(cur, pid, fid, lock=True)
            if row["merged_at"] is not None:
                raise ApiError(409, "already_merged", "Conflict", "This is already marked.")
            if _state_now(row) in ("rejected", "replaced"):
                raise ApiError(409, "not_current", "Conflict", "This fix is not current.")
            note = "waiting for a complete scan" if row["finding_id"] else "no finding to prove"
            cur.execute(
                "UPDATE fixes SET merged_at = now(), trust_note = %s WHERE id = %s", (note, fid)
            )
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action="fix.merged",
                target_id=fid,
            )
            return _shown(_one(cur, pid, fid))
