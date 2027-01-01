"""API for guard rules: read a sentence, save, switch on and off, try and compare (Phase 9E)."""

# ruff: noqa: B008

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import psycopg
from fastapi import Depends, FastAPI, Query, Response

from cloudspartanx.guard_clouds import clouds_of
from cloudspartanx.guard_compare import compare_rules, replay_rule
from cloudspartanx.guard_rules import (
    MAX_RULES,
    RULE_PREFIX,
    prepare_rule,
    reads_of,
    run_rule,
)
from cloudspartanx.guard_words import read_rule
from cloudspartanx.snapshot import cloud_of
from cloudspartanx_api.auth import Principal
from cloudspartanx_api.db import append_audit_event, connect, tx_lock, user_tx
from cloudspartanx_api.schemas import (
    ReadGuardRuleRequest,
    SaveGuardRuleRequest,
    SnapshotFindingInput,
    SwitchGuardRuleRequest,
    redact_and_scrub,
)

MAX_REPLAY = 30
_COLUMNS = """id, words, template, params, policy, policy_hash, plain, severity, state, version,
              last_result, created_at, updated_at"""


def _shown(row: dict[str, Any]) -> dict[str, Any]:
    out = {k: v for k, v in row.items() if k not in ("id", "created_at", "updated_at")}
    out["id"] = str(row["id"])
    out["created_at"] = row["created_at"].isoformat()
    out["updated_at"] = row["updated_at"].isoformat()
    out["clouds"] = clouds_of(row["policy"])
    return out


_STATES = ("unknown", "partial", "stale", "fresh")  # the worst first


def _together(clouds: dict[str, dict[str, Any]], unjudged: set[str]) -> dict[str, Any]:
    """One answer for all clouds: a clean cloud never hides another one."""
    said = list(clouds.values())
    status = "clean"
    if any(s["status"] == "breach" for s in said):
        status = "breach"
    elif unjudged or any(s["status"] != "clean" for s in said):
        status = "not_checked"
    return {
        "status": status,
        "breaches": sum(s["breaches"] for s in said),
        "not_checked": sum(s["not_checked"] for s in said) + len(unjudged),
        "snapshot_state": min(
            (s["snapshot_state"] for s in said),
            key=lambda state: _STATES.index(state) if state in _STATES else 0,
        ),
        "captured_at": max(s["captured_at"] for s in said),
        "clouds": dict(sorted(clouds.items())),
    }


def _latest_snapshot(
    cur: psycopg.Cursor[Any], pid: str, snapshot_id: str | None = None
) -> dict[str, Any] | None:
    if snapshot_id is None:
        cur.execute(
            """
            SELECT payload FROM snapshots WHERE project_id = %s
            ORDER BY captured_at DESC, id DESC LIMIT 1
            """,
            (pid,),
        )
    else:
        cur.execute(
            "SELECT payload FROM snapshots WHERE project_id = %s AND id = %s", (pid, snapshot_id)
        )
    row = cur.fetchone()
    return None if row is None else row["payload"]


def _close_findings(cur: psycopg.Cursor[Any], pid: str, rule_id: str, actor: str) -> None:
    """The rule is off, changed or gone. Its findings are closed, which is not the same as fixed."""
    name = f"{RULE_PREFIX}{rule_id}"
    cur.execute(
        """
        INSERT INTO finding_events
          (project_id, finding_id, event_type, from_state, to_state, reason, actor_id)
        SELECT project_id, id, 'closed', state, 'closed', 'the guard rule is not on any more', %s
        FROM findings
        WHERE project_id = %s AND rule = %s AND state NOT IN ('closed', 'fixed')
        """,
        (actor, pid, name),
    )
    cur.execute(
        """
        UPDATE suppressions SET ended_at = now()
        WHERE project_id = %s AND ended_at IS NULL
          AND finding_id IN (SELECT id FROM findings WHERE project_id = %s AND rule = %s)
        """,
        (pid, pid, name),
    )
    cur.execute(
        """
        UPDATE findings SET state = 'closed', updated_at = now()
        WHERE project_id = %s AND rule = %s AND state NOT IN ('closed', 'fixed')
        """,
        (pid, name),
    )


def run_rules_on_upload(
    cur: psycopg.Cursor[Any], pid: str, snapshot: dict[str, Any], captured_at: datetime
) -> tuple[list[SnapshotFindingInput], frozenset[tuple[str, str]]]:
    """Run every rule that is on. The snapshot is judged at the time when it was taken."""
    cur.execute(
        """
        SELECT id, policy, severity, last_result FROM guard_rules
        WHERE project_id = %s AND state = 'on' ORDER BY created_at, id
        """,
        (pid,),
    )
    found: list[SnapshotFindingInput] = []
    not_judged: set[tuple[str, str]] = set()
    rules = cur.fetchall()
    cur.execute("SELECT DISTINCT cloud FROM snapshots WHERE project_id = %s", (pid,))
    cloud = cloud_of(snapshot)
    scanned = {r["cloud"] for r in cur.fetchall()} | {cloud}
    for row in rules:
        policy, name = row["policy"], f"{RULE_PREFIX}{row['id']}"
        short, breaches, unjudged = run_rule(policy, snapshot, now=captured_at)
        if short["status"] == "not_counted":
            continue
        for res in breaches:
            found.append(
                SnapshotFindingInput(
                    resource_key=str(res["ResourceKey"]),
                    rule=name,
                    cause=str(policy["description"])[:500],
                    severity=row["severity"],
                    required_reads=res.get("Reads") or reads_of(policy),
                )
            )
        not_judged.update((key, name) for key in unjudged)
        last = row["last_result"] or {}
        # An answer from before there were clouds was one of AWS.
        per = dict(last.get("clouds") or ({"aws": last} if last else {}))
        before = (per.get(cloud) or {}).get("captured_at")
        if before is None or datetime.fromisoformat(before.replace("Z", "+00:00")) <= captured_at:
            short["captured_at"] = captured_at.isoformat()
            per[cloud] = short
            # A cloud that was scanned and that this rule has not judged yet is not clean.
            waiting = (scanned & set(clouds_of(policy))) - set(per)
            cur.execute(
                "UPDATE guard_rules SET last_result = %s::jsonb WHERE id = %s",
                (json.dumps(_together(per, waiting)), row["id"]),
            )
    return found, frozenset(not_judged)


def add_guard_routes(
    app: FastAPI, get_principal: Callable[..., Principal], require_db: Callable[[], str]
) -> None:
    from cloudspartanx_api.app import ApiError, _parse_uuid, _require_project_access

    def _one(cur: psycopg.Cursor[Any], pid: str, rid: str) -> dict[str, Any]:
        cur.execute(
            f"SELECT {_COLUMNS} FROM guard_rules WHERE project_id = %s AND id = %s", (pid, rid)
        )
        row = cur.fetchone()
        if row is None:
            raise ApiError(404, "not_found", "Not found")
        return row

    def _prepare(
        cur: psycopg.Cursor[Any], pid: str, body: SaveGuardRuleRequest
    ) -> tuple[str, dict[str, Any]]:
        """Read or take the rule, build it and prove it. Raises 422 with the question or reason."""
        words = str(redact_and_scrub(body.words))
        template, params = body.template, body.params
        if (template is None) != (params is None):
            raise ApiError(400, "invalid_rule", "Give both template and params, or neither")
        if template is None or params is None:
            reading = read_rule(body.words, snapshot=_latest_snapshot(cur, pid))
            if reading.status != "rule":
                code = "rule_unclear" if reading.status == "question" else "rule_refused"
                raise ApiError(422, code, "This rule was not saved", reading.message)
            template, params = reading.template, reading.params
        try:
            return words, prepare_rule(template, params)
        except ValueError as exc:
            raise ApiError(400, "invalid_rule", "Rule refused", str(exc)[:300]) from exc

    @app.post("/v1/projects/{project_id}/guard/read")
    def read_guard_rule(
        project_id: str, body: ReadGuardRuleRequest, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        """Show what a sentence would check. Nothing is saved."""
        pid = _parse_uuid(project_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            snapshot = _latest_snapshot(cur, pid)
        reading = read_rule(body.words, snapshot=snapshot)
        out: dict[str, Any] = {
            "status": reading.status,
            "words": body.words,
            "message": reading.message,
            "options": list(reading.options),
            "rule": None,
            "now": None,
        }
        if reading.status == "rule":
            out["rule"] = prepare_rule(reading.template, reading.params)
            if snapshot is not None:
                out["now"] = run_rule(out["rule"]["policy"], snapshot, now=datetime.now(UTC))[0]
        return out

    @app.post("/v1/projects/{project_id}/guard/rules", status_code=201)
    def save_guard_rule(
        project_id: str, body: SaveGuardRuleRequest, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="rules_write")
            tx_lock(cur, "snapshots", pid)
            cur.execute("SELECT count(*) AS n FROM guard_rules WHERE project_id = %s", (pid,))
            count = cur.fetchone()
            if count is not None and count["n"] >= MAX_RULES:
                raise ApiError(409, "too_many_rules", f"A project can hold {MAX_RULES} guard rules")
            words, rule = _prepare(cur, pid, body)
            cur.execute(
                f"""
                INSERT INTO guard_rules
                  (project_id, words, template, params, policy, policy_hash, plain, severity,
                   created_by)
                VALUES (%s, %s, %s, %s::jsonb, %s::jsonb, %s, %s, %s, %s)
                RETURNING {_COLUMNS}
                """,
                (
                    pid,
                    words,
                    rule["template"],
                    json.dumps(rule["params"]),
                    json.dumps(rule["policy"]),
                    rule["policy_hash"],
                    rule["plain"],
                    body.severity,
                    principal.user_id,
                ),
            )
            row = cur.fetchone()
            assert row is not None
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action="guard_rule.saved",
                target_id=str(row["id"]),
            )
        return {**_shown(row), "examples": rule["examples"]}

    @app.get("/v1/projects/{project_id}/guard/rules")
    def list_guard_rules(
        project_id: str, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            cur.execute(
                f"""
                SELECT {_COLUMNS} FROM guard_rules WHERE project_id = %s ORDER BY created_at, id
                """,
                (pid,),
            )
            rows = cur.fetchall()
        return {"items": [_shown(r) for r in rows]}

    @app.get("/v1/projects/{project_id}/guard/conflicts")
    def guard_conflicts(
        project_id: str, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        """Compare all saved rules on the latest snapshot."""
        pid = _parse_uuid(project_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            snapshot = _latest_snapshot(cur, pid)
            cur.execute(
                """
                SELECT id, policy FROM guard_rules WHERE project_id = %s ORDER BY created_at, id
                """,
                (pid,),
            )
            rules = [(str(r["id"]), r["policy"]) for r in cur.fetchall()]
        if snapshot is None:
            return {"captured_at": None, "notes": []}
        notes = compare_rules(rules, snapshot, now=datetime.now(UTC))
        return {"captured_at": snapshot.get("captured_at"), "notes": notes}

    @app.get("/v1/projects/{project_id}/guard/rules/{rule_id}")
    def get_guard_rule(
        project_id: str, rule_id: str, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        pid, rid = _parse_uuid(project_id), _parse_uuid(rule_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            row = _one(cur, pid, rid)
        try:
            examples = prepare_rule(row["template"], row["params"])["examples"]
        except ValueError:
            examples = []  # no longer proven: it cannot be switched on either
        return {**_shown(row), "examples": examples}

    @app.put("/v1/projects/{project_id}/guard/rules/{rule_id}")
    def change_guard_rule(
        project_id: str,
        rule_id: str,
        body: SaveGuardRuleRequest,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        """A change makes a new version. It is proven again, and it is not on."""
        pid, rid = _parse_uuid(project_id), _parse_uuid(rule_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="rules_write")
            tx_lock(cur, "snapshots", pid)
            current = _one(cur, pid, rid)
            if current["state"] == "on":  # this also switches the rule off
                _require_project_access(cur, principal, pid, action="rules_switch")
            words, rule = _prepare(cur, pid, body)
            _close_findings(cur, pid, rid, principal.user_id)
            cur.execute(
                f"""
                UPDATE guard_rules
                SET words = %s, template = %s, params = %s::jsonb, policy = %s::jsonb,
                    policy_hash = %s, plain = %s, severity = %s, state = 'verified',
                    version = version + 1, last_result = NULL, updated_at = now()
                WHERE project_id = %s AND id = %s
                RETURNING {_COLUMNS}
                """,
                (
                    words,
                    rule["template"],
                    json.dumps(rule["params"]),
                    json.dumps(rule["policy"]),
                    rule["policy_hash"],
                    rule["plain"],
                    body.severity,
                    pid,
                    rid,
                ),
            )
            row = cur.fetchone()
            assert row is not None
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action="guard_rule.changed",
                target_id=rid,
            )
        return {**_shown(row), "examples": rule["examples"]}

    @app.delete("/v1/projects/{project_id}/guard/rules/{rule_id}", status_code=204)
    def delete_guard_rule(
        project_id: str, rule_id: str, principal: Principal = Depends(get_principal)
    ) -> Response:
        pid, rid = _parse_uuid(project_id), _parse_uuid(rule_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="rules_write")
            tx_lock(cur, "snapshots", pid)
            current = _one(cur, pid, rid)
            if current["state"] == "on":  # this also switches the rule off
                _require_project_access(cur, principal, pid, action="rules_switch")
            _close_findings(cur, pid, rid, principal.user_id)
            cur.execute("DELETE FROM guard_rules WHERE project_id = %s AND id = %s", (pid, rid))
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action="guard_rule.deleted",
                target_id=rid,
            )
        return Response(status_code=204)

    def _switch(
        project_id: str, rule_id: str, principal: Principal, *, policy_hash: str | None
    ) -> dict[str, Any]:
        pid, rid = _parse_uuid(project_id), _parse_uuid(rule_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="rules_switch")
            tx_lock(cur, "snapshots", pid)
            row = _one(cur, pid, rid)
            if policy_hash is not None:
                # Prove it again now: the saved rule must be the one that the person saw.
                try:
                    proven = prepare_rule(row["template"], row["params"])
                except ValueError as exc:
                    raise ApiError(409, "rule_not_proven", "Conflict", str(exc)[:300]) from exc
                same = proven["policy_hash"] == row["policy_hash"] == policy_hash
                if not same or proven["policy"] != row["policy"]:
                    raise ApiError(
                        409, "rule_changed", "Conflict", "The rule is not the one you looked at."
                    )
            else:
                _close_findings(cur, pid, rid, principal.user_id)
            state = "on" if policy_hash is not None else "off"
            cur.execute(
                f"""
                UPDATE guard_rules SET state = %s, updated_at = now()
                WHERE project_id = %s AND id = %s RETURNING {_COLUMNS}
                """,
                (state, pid, rid),
            )
            changed = cur.fetchone()
            assert changed is not None
            append_audit_event(
                cur,
                project_id=pid,
                actor_id=principal.user_id,
                action=f"guard_rule.switched_{state}",
                target_id=rid,
            )
        return _shown(changed)

    @app.post("/v1/projects/{project_id}/guard/rules/{rule_id}/on")
    def switch_guard_rule_on(
        project_id: str,
        rule_id: str,
        body: SwitchGuardRuleRequest,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        return _switch(project_id, rule_id, principal, policy_hash=body.policy_hash)

    @app.post("/v1/projects/{project_id}/guard/rules/{rule_id}/off")
    def switch_guard_rule_off(
        project_id: str, rule_id: str, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        return _switch(project_id, rule_id, principal, policy_hash=None)

    @app.get("/v1/projects/{project_id}/guard/rules/{rule_id}/try")
    def try_guard_rule(
        project_id: str,
        rule_id: str,
        snapshot_id: str | None = Query(default=None),
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        """Run a saved rule on one snapshot. Nothing is saved and no finding is made."""
        pid, rid = _parse_uuid(project_id), _parse_uuid(rule_id)
        sid = _parse_uuid(snapshot_id) if snapshot_id else None
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            policy = _one(cur, pid, rid)["policy"]
            snapshot = _latest_snapshot(cur, pid, sid)
        if snapshot is None:
            raise ApiError(404, "not_found", "Not found", "There is no snapshot to try it on.")
        short, breaches, unjudged = run_rule(policy, snapshot, now=datetime.now(UTC))
        keys = [r.get("ResourceKey") for r in breaches]
        return {**short, "resource_keys": keys[:100], "not_judged_keys": unjudged[:100]}

    @app.get("/v1/projects/{project_id}/guard/rules/{rule_id}/replay")
    def replay_guard_rule(
        project_id: str,
        rule_id: str,
        limit: int = Query(default=10, ge=1, le=MAX_REPLAY),
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        """What would this rule have found in the last snapshots of the same account?"""
        pid, rid = _parse_uuid(project_id), _parse_uuid(rule_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            policy = _one(cur, pid, rid)["policy"]
            cur.execute(
                """
                SELECT s.payload FROM snapshots s
                JOIN (SELECT account_hash, region FROM snapshots WHERE project_id = %s
                      ORDER BY captured_at DESC, id DESC LIMIT 1) latest
                  ON latest.account_hash = s.account_hash AND latest.region = s.region
                WHERE s.project_id = %s ORDER BY s.captured_at DESC, s.id DESC LIMIT %s
                """,
                (pid, pid, limit),
            )
            snapshots = [r["payload"] for r in cur.fetchall()]
        return replay_rule(policy, snapshots, now=datetime.now(UTC))
