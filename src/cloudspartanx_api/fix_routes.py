"""API for fixes: register, decide, check before use, and prove after the merge (Phase 12)."""

# ruff: noqa: B008

from __future__ import annotations

import json
import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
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
from cloudspartanx.clock import utc_now
from cloudspartanx.drift_state import RULE_CHANGED, RULE_MISSING, RULE_UNMANAGED
from cloudspartanx.guard_rules import RULE_PREFIX
from cloudspartanx_api import governance
from cloudspartanx_api.auth import RIGHTS, Principal
from cloudspartanx_api.config import DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT, approval_days
from cloudspartanx_api.db import append_audit_event, connect, tx_lock, user_tx
from cloudspartanx_api.schemas import (
    CommentFixRequest,
    DecideFixRequest,
    EmergencyFixRequest,
    PassFixRequest,
    RegisterFixRequest,
    VerifyFixRequest,
    redact_and_scrub,
)

_SELECT = """
    SELECT x.*, r.source AS check_source, r.status AS check_status,
      r.payload -> 'change_kinds' AS change_kinds,
      coalesce((SELECT jsonb_agg(jsonb_build_object('user_id', a.user_id, 'comment', a.comment)
        ORDER BY a.seq) FROM fix_approvals a WHERE a.fix_id = x.id AND NOT a.ended),
        '[]'::jsonb) AS approvals_given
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
    out["environment"] = row["environment"]
    for k in ("assigned_to", "changes_by", "emergency_by", "reviewed_by"):
        out[k] = str(row[k]) if row[k] else None
    out["changes_comment"] = row["changes_comment"]
    out["automatic"] = row["auto_rule_version"] is not None
    out["automatic_rule_version"] = row["auto_rule_version"]
    out["approvals"] = row["approvals_given"]
    out["emergency"] = row["emergency_at"] is not None
    out["emergency_reason"] = row["emergency_reason"]
    out["emergency_review"] = _review_of(row)
    return out


def _review_of(row: dict[str, Any]) -> str | None:
    """Another person looks at an emergency within 24 hours, or it is shown as overdue."""
    if row["emergency_at"] is None:
        return None
    if row["reviewed_at"] is not None:
        return "done"
    late = utc_now() > row["emergency_at"] + governance.EMERGENCY_REVIEW
    return "overdue" if late else "waiting"


def _end_approvals(cur: psycopg.Cursor[Any], fix_id: str) -> None:
    cur.execute("UPDATE fix_approvals SET ended = true WHERE fix_id = %s AND NOT ended", (fix_id,))


def add_fix_routes(
    app: FastAPI, get_principal: Callable[..., Principal], require_db: Callable[[], str]
) -> None:
    from cloudspartanx_api.app import (
        ApiError,
        _decode_cursor,
        _encode_cursor,
        _get_roles,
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
            account = body.account_hash
            if finding is not None:
                cur.execute("SELECT resource_key FROM findings WHERE id = %s", (finding,))
                parts = str(cur.fetchone()["resource_key"]).split(":")
                account = parts[1] if len(parts) > 2 else account
            # An account that only the request names counts for who may decide. Anybody else
            # could name a development account to get the weaker rules for production.
            known = finding is not None or bool(
                _get_roles(cur, pid, principal.user_id) & RIGHTS["decide"]
            )
            environment = governance.environment_of(
                cur, pid, account if known else None, body.environment
            )
            version = version_of(
                before=body.before_hash,
                after=body.after_hash,
                other=body.other_hash,
                resource=resource,
                kind=body.change_kind,
                pr_url=body.pr_url,
                run_id=str(run["id"]),
            )
            cur.execute(  # a new version ends every approval of the old ones
                """
                UPDATE fix_approvals SET ended = true WHERE NOT ended AND fix_id IN (
                  SELECT id FROM fixes WHERE project_id = %s AND resource = %s
                    AND state IN ('waiting', 'approved'))
                """,
                (pid, resource),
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
                  change_kind, pr_url, check_run_id, finding_id, version_hash, created_by,
                  environment, account_hash)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id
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
                    environment,
                    account,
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
            if not _approve_by_rule(cur, pid, fid, principal.user_id):
                add_message(cur, pid, "fix.waiting", {"fix_id": fid}, [resource])
            return _shown(_one(cur, pid, fid))

    def _approve_by_rule(cur: psycopg.Cursor[Any], pid: str, fid: str, user_id: str) -> bool:
        """Automatic approval, only when an owner switched it on for this environment."""
        row = _one(cur, pid, fid)
        if row["environment"] == "production":
            return False
        cur.execute(
            "SELECT kinds, daily_limit, version FROM auto_rules "
            "WHERE project_id = %s AND environment = %s AND enabled",
            (pid, row["environment"]),
        )
        auto = cur.fetchone()
        kinds = row["change_kinds"]
        # What the server saw decides, not the name that the request gave the change.
        if auto is None or not kinds or not set(kinds) <= set(auto["kinds"]):
            return False
        cur.execute("SELECT 1 FROM approval_stops WHERE project_id = %s", (pid,))
        if cur.fetchone() is not None:
            return False
        if re.search(r"(^|\.)aws_(db|rds|dynamodb)_", row["resource"]):
            return False
        rule = governance.rule_of(cur, pid, row["environment"])
        now = utc_now()
        if governance.is_frozen(rule["frozen"], now):
            return False
        if rule["fresh_scan"] and not governance.has_fresh_scan(cur, pid, row["account_hash"]):
            return False
        cur.execute(
            "SELECT count(*) AS n FROM fixes WHERE project_id = %s AND environment = %s "
            "AND auto_rule_version IS NOT NULL AND decided_at >= %s",
            (pid, row["environment"], now.replace(hour=0, minute=0, second=0, microsecond=0)),
        )
        if cur.fetchone()["n"] >= auto["daily_limit"]:
            return False
        note = f"approved automatically by rule version {auto['version']}"
        cur.execute(
            "UPDATE fixes SET state = 'approved', auto_rule_version = %s, note = %s, "
            "decided_at = %s, expires_at = %s WHERE id = %s",
            (auto["version"], note, now, now + timedelta(days=approval_days()), fid),
        )
        append_audit_event(
            cur,
            project_id=pid,
            actor_id=user_id,
            action="fix.approved_automatically",
            target_id=fid,
        )
        add_message(cur, pid, "fix.approved", {"fix_id": fid}, [row["resource"]])
        return True

    def _asked_another(
        cur: psycopg.Cursor[Any], pid: str, row: dict[str, Any], principal: Principal
    ) -> bool:
        """Another person was asked to decide, and still may. Otherwise the fix is free again."""
        held = str(row["assigned_to"] or "")
        if not held or held == principal.user_id:
            return False
        return bool(_get_roles(cur, pid, held) & RIGHTS["decide"])

    def _may_approve(
        cur: psycopg.Cursor[Any], pid: str, row: dict[str, Any], principal: Principal
    ) -> dict[str, Any]:
        """The rule of now for this fix. Raises when this person may not approve it now."""
        rule = governance.rule_of(cur, pid, row["environment"])
        if not _get_roles(cur, pid, principal.user_id) & set(rule["roles"]):
            raise ApiError(403, "forbidden", "Forbidden", "The rule names other roles.")
        if governance.is_frozen(rule["frozen"], utc_now()):
            raise ApiError(409, "frozen", "Conflict", "Nothing may be approved at this time.")
        if rule["fresh_scan"] and not governance.has_fresh_scan(cur, pid, row["account_hash"]):
            raise ApiError(409, "no_fresh_scan", "Conflict", "The rule needs a new complete scan.")
        asker = str(row["changes_by"] or "")
        if asker and asker != principal.user_id and _get_roles(cur, pid, asker) & RIGHTS["decide"]:
            raise ApiError(409, "changes_asked", "Conflict", "Somebody asked for changes.")
        return rule

    def _waiting(
        cur: psycopg.Cursor[Any], pid: str, fid: str, version: str, principal: Principal
    ) -> dict[str, Any]:
        """A fix that waits, seen in this version, by a person who is not its author."""
        row = _one(cur, pid, fid, lock=True)
        if row["version_hash"] != version:
            raise ApiError(409, "other_version", "Conflict", "This is not the version you saw.")
        if row["state"] != "waiting":
            raise ApiError(409, "conflict", "Conflict", f"approval is already {row['state']}")
        cur.execute("SELECT csx_member_count(%s) AS n", (pid,))
        if str(row["created_by"]) == principal.user_id and cur.fetchone()["n"] > 1:
            raise ApiError(403, "forbidden", "Forbidden", "This is your own change.")
        return row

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
            role = _require_project_access(cur, principal, pid, action="decide")
            row = _one(cur, pid, fid, lock=True)
            if row["version_hash"] != body.version_hash:
                raise ApiError(409, "other_version", "Conflict", "This is not the version you saw.")
            if _asked_another(cur, pid, row, principal):
                raise ApiError(403, "forbidden", "Forbidden", "Another person was asked to decide.")
            rule = None
            if body.decision == "approved" and row["state"] == "waiting":
                rule = _may_approve(cur, pid, row, principal)
            if row["created_by"] is None and body.decision == "approved":
                raise ApiError(409, "no_author", "Conflict", "Its author has left. Register again.")
            cur.execute("SELECT csx_member_count(%s) AS n", (pid,))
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
            if rule is not None:
                cur.execute(
                    "SELECT 1 FROM fix_approvals WHERE fix_id = %s AND user_id = %s AND NOT ended",
                    (fid, principal.user_id),
                )
                if cur.fetchone() is not None:
                    raise ApiError(409, "conflict", "Conflict", "You approved this already.")
                cur.execute(
                    "INSERT INTO fix_approvals "
                    "(fix_id, project_id, user_id, comment, rule_version) "
                    "VALUES (%s, %s, %s, %s, %s)",
                    (fid, pid, principal.user_id, new.reason, rule["version"]),
                )
                given = governance.valid_approvals(cur, fid, rule["roles"])
                if len(given) < rule["approvals"]:
                    cur.execute(
                        "UPDATE fixes SET assigned_to = NULL, changes_by = NULL, "
                        "changes_comment = '', note = %s WHERE id = %s",
                        (f"{len(given)} of {rule['approvals']} approvals", fid),
                    )
                    append_audit_event(
                        cur,
                        project_id=pid,
                        actor_id=principal.user_id,
                        action="fix.one_approval",
                        target_id=fid,
                    )
                    return _shown(_one(cur, pid, fid))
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
            roles = _get_roles(cur, pid, approver) if approver else frozenset()
            rule = governance.rule_of(cur, pid, row["environment"])
            given = governance.valid_approvals(cur, fid, rule["roles"])
            authorized = bool(roles & RIGHTS["decide"])
            missing = ""
            if row["auto_rule_version"] is not None:
                cur.execute(
                    "SELECT 1 FROM auto_rules WHERE project_id = %s AND environment = %s "
                    "AND enabled AND version = %s",
                    (pid, row["environment"], row["auto_rule_version"]),
                )
                authorized = cur.fetchone() is not None
                missing = "" if authorized else "the rule of the automatic approval has changed"
            elif row["emergency_at"] is None and len(given) < rule["approvals"]:
                missing = f"the rule needs {rule['approvals']} approvals, {len(given)} count"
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
            approver_still_authorized=authorized,
            now=datetime.now(UTC),
        )
        if ok and missing:
            ok, reason = False, missing
        elif not ok and missing and row["auto_rule_version"] is not None:
            reason = missing
        return {"ok": ok, "reason": reason, "version_hash": row["version_hash"]}

    @app.post("/v1/projects/{project_id}/fixes/{fix_id}/changes")
    def ask_for_changes(
        project_id: str,
        fix_id: str,
        body: CommentFixRequest,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid, fid = _parse_uuid(project_id), _parse_uuid(fix_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            tx_lock(cur, "members", pid)
            _require_project_access(cur, principal, pid, action="decide")
            _waiting(cur, pid, fid, body.version_hash, principal)
            _end_approvals(cur, fid)
            cur.execute(
                "UPDATE fixes SET changes_by = %s, changes_comment = %s, changes_at = now(), "
                "note = 'changes were asked for' WHERE id = %s",
                (principal.user_id, str(redact_and_scrub(body.comment)), fid),
            )
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action="fix.changes_requested",
                target_id=fid,
            )
            return _shown(_one(cur, pid, fid))

    @app.post("/v1/projects/{project_id}/fixes/{fix_id}/pass")
    def pass_on(
        project_id: str,
        fix_id: str,
        body: PassFixRequest,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        """Ask another person who has the right to decide."""
        pid, fid = _parse_uuid(project_id), _parse_uuid(fix_id)
        other = _parse_uuid(body.user_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            tx_lock(cur, "members", pid)
            role = _require_project_access(cur, principal, pid, action="decide")
            row = _waiting(cur, pid, fid, body.version_hash, principal)
            if _asked_another(cur, pid, row, principal) and role != "owner":
                raise ApiError(403, "forbidden", "Forbidden", "Another person was asked.")
            roles = _get_roles(cur, pid, other)
            if not roles & RIGHTS["decide"] or other == str(row["created_by"]):
                raise ApiError(409, "cannot_decide", "Conflict", "This person cannot decide it.")
            note = str(redact_and_scrub(body.comment))[:400]
            cur.execute(
                "UPDATE fixes SET assigned_to = %s, note = %s WHERE id = %s",
                (other, f"passed on: {note}", fid),
            )
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action="fix.passed_on",
                target_id=fid,
            )
            return _shown(_one(cur, pid, fid))

    @app.post("/v1/projects/{project_id}/fixes/{fix_id}/emergency")
    def emergency(
        project_id: str,
        fix_id: str,
        body: EmergencyFixRequest,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        """Replace missing approvals. Never a Block or a Not checked: only a Pass is registered."""
        pid, fid = _parse_uuid(project_id), _parse_uuid(fix_id)
        reason = str(redact_and_scrub(body.reason)).strip()
        if sum(c.isalpha() for c in reason) < 20:
            raise ApiError(
                422, "validation_error", "Validation failed", "Give a reason of 20 letters or more."
            )
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            tx_lock(cur, "members", pid)
            _require_project_access(cur, principal, pid, action="decide")
            cur.execute(
                "SELECT 1 FROM emergency_settings WHERE project_id = %s AND enabled", (pid,)
            )
            if cur.fetchone() is None:
                raise ApiError(409, "emergency_off", "Conflict", "The emergency path is off.")
            row = _waiting(cur, pid, fid, body.version_hash, principal)
            _may_approve(cur, pid, row, principal)
            now = utc_now()
            cur.execute(
                "UPDATE fixes SET state = 'approved', approver_id = %s, reason = %s, "
                "note = 'emergency: approvals were replaced', emergency_by = %s, "
                "emergency_reason = %s, emergency_at = %s, decided_at = %s, expires_at = %s, "
                "self_approved = %s WHERE id = %s",
                (
                    principal.user_id,
                    reason,
                    principal.user_id,
                    reason,
                    now,
                    now,
                    now + timedelta(days=approval_days()),
                    str(row["created_by"]) == principal.user_id,
                    fid,
                ),
            )
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action="fix.approved_by_emergency",
                target_id=fid,
            )
            cur.execute(  # the message is for every owner of the project
                """
                SELECT user_id FROM members WHERE project_id = %s AND role = 'owner'
                UNION SELECT m.user_id FROM team_projects p JOIN team_members m USING (team_id)
                  WHERE p.project_id = %s AND p.role = 'owner'
                """,
                (pid, pid),
            )
            owners = sorted(str(r["user_id"]) for r in cur.fetchall())
            add_message(
                cur,
                pid,
                "fix.emergency",
                {"fix_id": fid, "for_owners": owners, "review_within_hours": 24},
                [row["resource"]],
            )
            return _shown(_one(cur, pid, fid))

    @app.post("/v1/projects/{project_id}/fixes/{fix_id}/review")
    def review(
        project_id: str, fix_id: str, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        """Another person looks at an emergency approval."""
        pid, fid = _parse_uuid(project_id), _parse_uuid(fix_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="decide")
            row = _one(cur, pid, fid, lock=True)
            if row["emergency_at"] is None or row["reviewed_at"] is not None:
                raise ApiError(409, "conflict", "Conflict", "There is nothing to look at.")
            if str(row["emergency_by"]) == principal.user_id:
                raise ApiError(403, "forbidden", "Forbidden", "Another person must look at it.")
            cur.execute(
                "UPDATE fixes SET reviewed_by = %s, reviewed_at = now() WHERE id = %s",
                (principal.user_id, fid),
            )
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action="fix.emergency_reviewed",
                target_id=fid,
            )
            return _shown(_one(cur, pid, fid))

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
