"""API for connections to other tools, what comes in from outside, and their findings (Phase 24).

The API never sees a secret: it only says which environment variable of the sender holds it.
"""

# ruff: noqa: B008

from __future__ import annotations

import ipaddress
import re
import urllib.parse
from collections.abc import Callable
from typing import Any

from fastapi import Depends, FastAPI, Request, Response
from starlette.concurrency import run_in_threadpool

from cloudspartanx import findings_import
from cloudspartanx.webhook import is_forbidden_ip
from cloudspartanx_api import connectors, governance
from cloudspartanx_api.auth import Principal
from cloudspartanx_api.db import append_audit_event, connect, tx_lock, user_tx
from cloudspartanx_api.schemas import (
    ConnectionChange,
    ConnectionRequest,
    ImportRequest,
    redact_and_scrub,
)

_REPOSITORY = re.compile(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}")
_JIRA_PROJECT = re.compile(r"[A-Z][A-Z0-9_]{1,19}")
# kind -> (needed settings, allowed settings)
_SETTINGS: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "slack": (frozenset(), frozenset()),
    "webhook": (frozenset({"url"}), frozenset({"url"})),
    "siem": (frozenset({"url"}), frozenset({"url"})),
    "jira": (
        frozenset({"base_url", "project_key"}),
        frozenset({"base_url", "project_key", "issue_type"}),
    ),
    "github_issues": (frozenset({"repository"}), frozenset({"repository", "api_url"})),
    "github_events": (frozenset({"repository"}), frozenset({"repository"})),
    "findings_import": (frozenset(), frozenset()),
}


def check_address(url: str) -> str:
    """https to a public address. The sender checks the address again before every request."""
    parsed = urllib.parse.urlparse(url)
    if connectors._local_allowed(url):
        return url
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("an address starts with https://")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("an address holds no user, password or query: those belong in the secret")
    host = parsed.hostname.lower().rstrip(".")
    try:
        ipaddress.ip_address(host)
        private = is_forbidden_ip(host)
    except ValueError:
        private = host == "localhost" or host.endswith((".localhost", ".local", ".internal"))
    if private:
        raise ValueError("a private address is not allowed")
    return url


def check_settings(kind: str, config: dict[str, Any]) -> dict[str, str]:
    needed, allowed = _SETTINGS[kind]
    if not needed <= set(config) <= allowed:
        raise ValueError(f"{kind} has these settings: {', '.join(sorted(allowed)) or 'none'}")
    if not all(isinstance(v, str) and 0 < len(v) <= 300 for v in config.values()):
        raise ValueError("every setting is a short text")
    for name in ("url", "base_url", "api_url"):
        if name in config:
            check_address(config[name])
    if "repository" in config and (
        not _REPOSITORY.fullmatch(config["repository"])
        or ".." in config["repository"]
        or config["repository"].startswith(".")
    ):
        raise ValueError("a repository is written as owner/name")
    if "project_key" in config and not _JIRA_PROJECT.fullmatch(config["project_key"]):
        raise ValueError("a Jira project key is capital letters and digits")
    return dict(config)


def _shown(row: dict[str, Any]) -> dict[str, Any]:
    cid = str(row["id"])
    times = ("tested_at", "last_success_at", "last_failure_at", "scan_wanted_at", "created_at")
    return {
        "id": cid,
        "kind": row["kind"],
        "name": row["name"],
        "settings": row["config"],
        "news": row["news"],
        "min_severity": row["min_severity"],
        "environments": row["environments"],
        "send_names": row["send_names"],
        "state": "paused" if row["paused"] else row["status"],
        "reason": row["reason"],
        "secret_variable": (
            None if row["kind"] == "findings_import" else connectors.secret_name(cid)
        ),
        "test_waiting": row["test_wanted_at"] is not None,
        "test_passed": row["test_passed"],
        **{name: row[name].isoformat() if row[name] else None for name in times},
    }


def add_connection_routes(
    app: FastAPI, get_principal: Callable[..., Principal], require_db: Callable[[], str]
) -> None:
    from cloudspartanx_api.app import ApiError, _parse_uuid, _require_project_access

    def _bad(detail: str) -> ApiError:
        return ApiError(422, "validation_error", "Validation failed", detail[:200])

    def _one(cur: Any, pid: str, cid: str, *, lock: bool = False) -> dict[str, Any]:
        cur.execute(
            "SELECT * FROM connections WHERE project_id = %s AND id = %s AND removed_at IS NULL"
            + (" FOR UPDATE" if lock else ""),
            (pid, cid),
        )
        row = cur.fetchone()
        if row is None:
            raise ApiError(404, "not_found", "Not found")
        return dict(row)

    def _audit(cur: Any, pid: str, principal: Principal, action: str, target: str) -> None:
        append_audit_event(
            cur, project_id=pid, actor_id=principal.user_id, action=action, target_id=target
        )

    base = "/v1/projects/{project_id}/connections"
    one = base + "/{connection_id}"

    @app.post(base, status_code=201)
    def create(
        project_id: str, body: ConnectionRequest, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        try:
            config = check_settings(body.kind, body.settings)
        except ValueError as exc:
            raise _bad(str(exc)) from exc
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            tx_lock(cur, "connections", pid)
            _require_project_access(cur, principal, pid, action="admin")
            cur.execute(
                "SELECT count(*) AS n FROM connections "
                "WHERE project_id = %s AND removed_at IS NULL",
                (pid,),
            )
            if cur.fetchone()["n"] >= 20:
                raise ApiError(409, "too_many", "Conflict", "A project has 20 connections at most.")
            status = "not_tested" if body.kind == "findings_import" else "needs_secret"
            cur.execute(
                """
                INSERT INTO connections (project_id, kind, name, config, news, min_severity,
                  environments, send_names, status, created_by)
                VALUES (%s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s, %s) RETURNING *
                """,
                (
                    pid,
                    body.kind,
                    str(redact_and_scrub(body.name)),
                    governance.as_json(config),
                    sorted(set(body.news)),
                    body.min_severity,
                    sorted(set(body.environments)),
                    body.send_names,
                    status,
                    principal.user_id,
                ),
            )
            row = dict(cur.fetchone())
            _audit(cur, pid, principal, "connection.created", str(row["id"]))
        return _shown(row)

    @app.get(base)
    def list_all(project_id: str, principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="admin")
            cur.execute(
                "SELECT * FROM connections WHERE project_id = %s AND removed_at IS NULL "
                "ORDER BY created_at, id",
                (pid,),
            )
            rows = cur.fetchall()
        return {"items": [_shown(dict(r)) for r in rows]}

    @app.patch(one)
    def change(
        project_id: str,
        connection_id: str,
        body: ConnectionChange,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid, cid = _parse_uuid(project_id), _parse_uuid(connection_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="admin")
            row = _one(cur, pid, cid, lock=True)
            config = row["config"]
            if body.settings is not None:
                try:
                    config = check_settings(row["kind"], body.settings)
                except ValueError as exc:
                    raise _bad(str(exc)) from exc
            sent = body.model_fields_set
            # The secret was set for this address. Another address needs a new connection, or
            # an owner could send the secret anywhere.
            fixed = ("url", "base_url", "api_url")
            if any(config.get(name) != row["config"].get(name) for name in fixed):
                raise ApiError(
                    409,
                    "address_fixed",
                    "Conflict",
                    "The address cannot change. Make a new connection for another one.",
                )
            # New settings have not been tested.
            status = row["status"]
            if config != row["config"] and status != "needs_secret":
                status = "not_tested"
            cur.execute(
                """
                UPDATE connections SET name = %s, config = %s::jsonb, news = %s,
                  min_severity = %s, environments = %s, send_names = %s, status = %s,
                  updated_at = now() WHERE id = %s
                """,
                (
                    str(redact_and_scrub(body.name)) if body.name else row["name"],
                    governance.as_json(config),
                    sorted(set(body.news)) if body.news is not None else row["news"],
                    body.min_severity if "min_severity" in sent else row["min_severity"],
                    (
                        sorted(set(body.environments))
                        if body.environments is not None
                        else row["environments"]
                    ),
                    body.send_names if body.send_names is not None else row["send_names"],
                    status,
                    cid,
                ),
            )
            _audit(cur, pid, principal, "connection.changed", cid)
            return _shown(_one(cur, pid, cid))

    @app.delete(one, status_code=204)
    def remove(
        project_id: str, connection_id: str, principal: Principal = Depends(get_principal)
    ) -> Response:
        pid, cid = _parse_uuid(project_id), _parse_uuid(connection_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="admin")
            _one(cur, pid, cid, lock=True)
            cur.execute(
                "UPDATE connection_deliveries SET status = 'skipped' "
                "WHERE connection_id = %s AND status = 'waiting'",
                (cid,),
            )
            cur.execute("UPDATE connections SET removed_at = now() WHERE id = %s", (cid,))
            _audit(cur, pid, principal, "connection.removed", cid)
        return Response(status_code=204)

    def _switch(
        project_id: str, connection_id: str, principal: Principal, what: str
    ) -> dict[str, Any]:
        pid, cid = _parse_uuid(project_id), _parse_uuid(connection_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="admin")
            _one(cur, pid, cid, lock=True)
            if what == "test":
                cur.execute("UPDATE connections SET test_wanted_at = now() WHERE id = %s", (cid,))
            else:
                cur.execute(
                    "UPDATE connections SET paused = %s, not_before = NULL, updated_at = now() "
                    "WHERE id = %s",
                    (what == "pause", cid),
                )
                if what == "resume":
                    cur.execute(
                        "UPDATE connection_deliveries SET next_try_at = now() "
                        "WHERE connection_id = %s AND status = 'waiting'",
                        (cid,),
                    )
            action = {"test": "tested", "pause": "paused", "resume": "resumed"}[what]
            _audit(cur, pid, principal, f"connection.{action}", cid)
            return _shown(_one(cur, pid, cid))

    @app.post(one + "/test", status_code=202)
    def test(
        project_id: str, connection_id: str, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        return _switch(project_id, connection_id, principal, "test")

    @app.post(one + "/pause")
    def pause(
        project_id: str, connection_id: str, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        return _switch(project_id, connection_id, principal, "pause")

    @app.post(one + "/resume")
    def resume(
        project_id: str, connection_id: str, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        return _switch(project_id, connection_id, principal, "resume")

    @app.get(one + "/deliveries")
    def deliveries(
        project_id: str, connection_id: str, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        pid, cid = _parse_uuid(project_id), _parse_uuid(connection_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="admin")
            _one(cur, pid, cid)
            cur.execute(
                "SELECT id, news, severity, environment, status, attempts, error, created_at "
                "FROM connection_deliveries WHERE connection_id = %s ORDER BY seq DESC LIMIT 100",
                (cid,),
            )
            rows = cur.fetchall()
        return {
            "items": [
                {**dict(r), "id": str(r["id"]), "created_at": r["created_at"].isoformat()}
                for r in rows
            ]
        }

    @app.post(one + "/deliveries/{delivery_id}/resend")
    def resend(
        project_id: str,
        connection_id: str,
        delivery_id: str,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid, cid = _parse_uuid(project_id), _parse_uuid(connection_id)
        did = _parse_uuid(delivery_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="admin")
            _one(cur, pid, cid)
            cur.execute(
                "SELECT status FROM connection_deliveries WHERE connection_id = %s AND id = %s "
                "FOR UPDATE",
                (cid, did),
            )
            row = cur.fetchone()
            if row is None:
                raise ApiError(404, "not_found", "Not found")
            if row["status"] != "failed":
                raise ApiError(409, "not_failed", "Conflict", "Only a failed one is sent again.")
            cur.execute(
                "UPDATE connection_deliveries SET status = 'waiting', attempts = 0, error = '', "
                "next_try_at = now() WHERE id = %s",
                (did,),
            )
            _audit(cur, pid, principal, "connection.resent", did)
        return {"id": did, "status": "waiting"}

    # ---- what comes in from outside -----------------------------------------------------------
    @app.post("/v1/hooks/github/{connection_id}", status_code=202)
    async def github_hook(connection_id: str, request: Request) -> dict[str, bool]:
        """The signature takes the place of a token. Without one the request is refused, and
        with one there is one answer for everything, so it does not tell whether a connection
        exists."""
        signature = request.headers.get("x-hub-signature-256", "")
        if not signature:
            raise ApiError(401, "not_signed", "Unauthorized")
        body = await request.body()
        delivery = request.headers.get("x-github-delivery", "")
        event = request.headers.get("x-github-event", "")
        try:
            cid = _parse_uuid(connection_id)
        except ApiError:
            cid = ""
        if (
            cid
            and event in ("push", "pull_request")
            and re.fullmatch(r"sha256=[0-9a-f]{64}", signature)
            and re.fullmatch(r"[A-Za-z0-9-]{1,100}", delivery)
        ):

            def keep() -> None:
                with connect(require_db()) as conn, conn.transaction(), conn.cursor() as cur:
                    cur.execute(
                        "SELECT csx_hook_receive(%s, %s, %s, %s, %s)",
                        (cid, delivery, event, signature, body),
                    )

            await run_in_threadpool(keep)
        return {"received": True}

    @app.get("/v1/projects/{project_id}/scan-wishes")
    def scan_wishes(
        project_id: str, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            cur.execute(
                "SELECT max(scan_wanted_at) AS at FROM connections "
                "WHERE project_id = %s AND removed_at IS NULL",
                (pid,),
            )
            at = cur.fetchone()["at"]
        return {"wanted_at": at.isoformat() if at else None}

    @app.post(one + "/findings")
    def import_findings(
        project_id: str,
        connection_id: str,
        body: ImportRequest,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid, cid = _parse_uuid(project_id), _parse_uuid(connection_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            tx_lock(cur, "external", pid)
            _require_project_access(cur, principal, pid, action="write_ops")
            connection = _one(cur, pid, cid)
            if connection["kind"] != "findings_import" or connection["paused"]:
                raise ApiError(409, "conflict", "Conflict", "This connection takes no findings.")
            try:
                reports = findings_import.read_document(body.document)
            except ValueError as exc:
                raise _bad(str(exc)) from exc
            tools = []
            for report in reports:
                cur.execute(
                    "SELECT key, rule, title, severity, location, state FROM external_findings "
                    "WHERE project_id = %s AND tool = %s",
                    (pid, report.tool),
                )
                old = {r["key"]: {k: r[k] for k in r if k != "key"} for r in cur.fetchall()}
                new, counts = findings_import.merge(old, report, complete=body.complete)
                for key, value in new.items():
                    value = redact_and_scrub(value)
                    cur.execute(
                        """
                        INSERT INTO external_findings
                          (project_id, tool, key, rule, title, severity, location, state)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (project_id, tool, key) DO UPDATE SET
                          rule = EXCLUDED.rule, title = EXCLUDED.title,
                          severity = EXCLUDED.severity, location = EXCLUDED.location,
                          state = EXCLUDED.state, last_seen_at = now()
                        WHERE (external_findings.rule, external_findings.title,
                          external_findings.severity, external_findings.location,
                          external_findings.state) IS DISTINCT FROM (EXCLUDED.rule,
                          EXCLUDED.title, EXCLUDED.severity, EXCLUDED.location, EXCLUDED.state)
                        """,
                        (
                            pid,
                            report.tool,
                            key,
                            value["rule"],
                            value["title"],
                            value["severity"],
                            value["location"],
                            value["state"],
                        ),
                    )
                tools.append({"tool": report.tool, **counts})
            _audit(cur, pid, principal, "external.imported", cid)
        return {"tools": tools}

    @app.get("/v1/projects/{project_id}/external-findings")
    def external_findings(
        project_id: str, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            cur.execute(
                "SELECT tool, rule, title, severity, location, state, first_seen_at "
                "FROM external_findings WHERE project_id = %s "
                "ORDER BY tool, state, rule, location, key LIMIT 1000",
                (pid,),
            )
            rows = cur.fetchall()
        return {
            "note": "Reported by other tools. CloudSpartanX did not check these.",
            "items": [{**dict(r), "first_seen_at": r["first_seen_at"].isoformat()} for r in rows],
        }
