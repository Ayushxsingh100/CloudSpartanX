"""API for organisations, teams, invitations, tokens for programs and rules (Phase 22)."""

# ruff: noqa: B008

from __future__ import annotations

import secrets
from collections.abc import Callable
from datetime import timedelta
from typing import Any

import psycopg
from fastapi import Depends, FastAPI, Response

from cloudspartanx.clock import utc_now
from cloudspartanx_api import governance
from cloudspartanx_api.auth import (
    RIGHTS,
    Principal,
    clamp_token_expiry,
    generate_api_token,
    hash_token,
)
from cloudspartanx_api.db import append_audit_event, connect, tx_lock, user_tx
from cloudspartanx_api.fix_routes import end_approvals_of
from cloudspartanx_api.schemas import (
    AcceptInvitationRequest,
    ApprovalRuleRequest,
    AutoApprovalRequest,
    AutomationTokenRequest,
    EmergencySettingRequest,
    EnvironmentRequest,
    InviteRequest,
    NameRequest,
    TeamGroupsRequest,
    TeamRoleRequest,
    UserRequest,
)

INVITATION_DAYS = 7


def add_team_routes(
    app: FastAPI, get_principal: Callable[..., Principal], require_db: Callable[[], str]
) -> None:
    from cloudspartanx_api.app import ApiError, _parse_uuid, _require_project_access

    def _not_found() -> ApiError:
        return ApiError(404, "not_found", "Not found")

    def _account_only(principal: Principal) -> None:
        """A token for one project or for reading only does not manage people."""
        if principal.limited:
            raise ApiError(403, "forbidden", "Forbidden")

    def _org_admin(cur: psycopg.Cursor[Any], oid: str) -> None:
        cur.execute("SELECT csx_org_visible(%s) AS seen, csx_org_admin(%s) AS admin", (oid, oid))
        row = cur.fetchone()
        if not row["seen"]:
            raise _not_found()
        if not row["admin"]:
            raise ApiError(403, "forbidden", "Forbidden")

    def _team(cur: psycopg.Cursor[Any], oid: str, tid: str) -> None:
        cur.execute("SELECT 1 FROM teams WHERE organisation_id = %s AND id = %s", (oid, tid))
        if cur.fetchone() is None:
            raise _not_found()

    def _lock_team(cur: psycopg.Cursor[Any], tid: str) -> list[str]:
        """No approval is decided while the team changes. Returns the people of the team."""
        cur.execute(
            "SELECT project_id FROM team_projects WHERE team_id = %s ORDER BY project_id", (tid,)
        )
        for row in cur.fetchall():
            tx_lock(cur, "members", str(row["project_id"]))
        cur.execute("SELECT user_id FROM team_members WHERE team_id = %s", (tid,))
        return [str(r["user_id"]) for r in cur.fetchall()]

    def _lock_organisation(cur: psycopg.Cursor[Any], oid: str) -> None:
        cur.execute("SELECT csx_org_project_ids(%s) AS pid", (oid,))
        for row in cur.fetchall():
            tx_lock(cur, "members", str(row["pid"]))

    def _end_lost(cur: psycopg.Cursor[Any], *people: str) -> None:
        for uid in people:
            cur.execute("SELECT csx_end_lost_approvals(%s)", (uid,))

    def _person(cur: psycopg.Cursor[Any], uid: str) -> None:
        cur.execute("SELECT csx_person_kind(%s) AS kind", (uid,))
        kind = cur.fetchone()["kind"]
        if kind is None:
            raise _not_found()
        if kind == "automation":
            raise ApiError(409, "a_program", "Conflict", "This is the token of a program.")

    def _audit(
        cur: psycopg.Cursor[Any], principal: Principal, action: str, target: str, pid: Any = None
    ) -> None:
        append_audit_event(
            cur, project_id=pid, actor_id=principal.user_id, action=action, target_id=target
        )

    # ---- organisations ----------------------------------------------------------------------
    @app.post("/v1/organisations", status_code=201)
    def create_organisation(
        body: NameRequest, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        _account_only(principal)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            cur.execute("SELECT csx_create_organisation(%s) AS id", (body.name,))
            oid = str(cur.fetchone()["id"])
            _audit(cur, principal, "organisation.created", oid)
        return {"id": oid, "name": body.name, "owner": True}

    @app.get("/v1/organisations")
    def list_organisations(principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        _account_only(principal)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            cur.execute(
                "SELECT id, name, csx_org_admin(id) AS owner FROM organisations ORDER BY name, id"
            )
            rows = cur.fetchall()
        return {
            "items": [{"id": str(r["id"]), "name": r["name"], "owner": r["owner"]} for r in rows]
        }

    @app.patch("/v1/organisations/{organisation_id}")
    def rename_organisation(
        organisation_id: str, body: NameRequest, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        oid = _parse_uuid(organisation_id)
        _account_only(principal)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _org_admin(cur, oid)
            cur.execute("UPDATE organisations SET name = %s WHERE id = %s", (body.name, oid))
            _audit(cur, principal, "organisation.renamed", oid)
        return {"id": oid, "name": body.name, "owner": True}

    @app.post("/v1/organisations/{organisation_id}/blocked", status_code=201)
    def switch_person_off(
        organisation_id: str, body: UserRequest, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        oid, uid = _parse_uuid(organisation_id), _parse_uuid(body.user_id)
        _account_only(principal)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _org_admin(cur, oid)
            if uid == principal.user_id:
                raise ApiError(409, "yourself", "Conflict", "You cannot switch yourself off.")
            _person(cur, uid)
            tx_lock(cur, "organisation", oid)
            _lock_organisation(cur, oid)  # nobody leaves between the check and the change
            cur.execute("SELECT csx_block_leaves_no_owner(%s, %s) AS bad", (oid, uid))
            if cur.fetchone()["bad"]:
                raise ApiError(
                    409, "last_owner", "Conflict", "A project would be left with no administrator."
                )
            cur.execute(
                "INSERT INTO organisation_blocked (organisation_id, user_id) VALUES (%s, %s) "
                "ON CONFLICT DO NOTHING",
                (oid, uid),
            )
            _end_lost(cur, uid)
            _audit(cur, principal, "organisation.person_off", uid)
        return {"user_id": uid, "off": True}

    @app.delete("/v1/organisations/{organisation_id}/blocked/{user_id}", status_code=204)
    def switch_person_on(
        organisation_id: str, user_id: str, principal: Principal = Depends(get_principal)
    ) -> Response:
        oid, uid = _parse_uuid(organisation_id), _parse_uuid(user_id)
        _account_only(principal)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _org_admin(cur, oid)
            cur.execute(
                "DELETE FROM organisation_blocked WHERE organisation_id = %s AND user_id = %s",
                (oid, uid),
            )
            if cur.rowcount:
                _audit(cur, principal, "organisation.person_on", uid)
        return Response(status_code=204)

    # ---- teams ------------------------------------------------------------------------------
    @app.post("/v1/organisations/{organisation_id}/teams", status_code=201)
    def create_team(
        organisation_id: str, body: NameRequest, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        oid = _parse_uuid(organisation_id)
        _account_only(principal)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _org_admin(cur, oid)
            try:
                with cur.connection.transaction():
                    cur.execute(
                        "INSERT INTO teams (organisation_id, name) VALUES (%s, %s) RETURNING id",
                        (oid, body.name),
                    )
            except psycopg.errors.UniqueViolation as exc:
                raise ApiError(409, "name_used", "Conflict", "A team has this name.") from exc
            tid = str(cur.fetchone()["id"])
            _audit(cur, principal, "team.created", tid)
        return {"id": tid, "name": body.name}

    @app.get("/v1/organisations/{organisation_id}/teams")
    def list_teams(
        organisation_id: str, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        oid = _parse_uuid(organisation_id)
        _account_only(principal)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            cur.execute("SELECT csx_org_visible(%s) AS seen", (oid,))
            if not cur.fetchone()["seen"]:
                raise _not_found()
            cur.execute(
                """
                SELECT t.id, t.name, coalesce(array_agg(m.user_id::text ORDER BY m.user_id)
                  FILTER (WHERE m.user_id IS NOT NULL), '{}') AS members
                FROM teams t LEFT JOIN team_members m ON m.team_id = t.id
                WHERE t.organisation_id = %s GROUP BY t.id ORDER BY t.name, t.id
                """,
                (oid,),
            )
            rows = cur.fetchall()
        return {
            "items": [
                {"id": str(r["id"]), "name": r["name"], "members": r["members"]} for r in rows
            ]
        }

    @app.delete("/v1/organisations/{organisation_id}/teams/{team_id}", status_code=204)
    def delete_team(
        organisation_id: str, team_id: str, principal: Principal = Depends(get_principal)
    ) -> Response:
        oid, tid = _parse_uuid(organisation_id), _parse_uuid(team_id)
        _account_only(principal)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _org_admin(cur, oid)
            _team(cur, oid, tid)
            people = _lock_team(cur, tid)
            cur.execute("DELETE FROM teams WHERE id = %s", (tid,))
            _end_lost(cur, *people)
            _audit(cur, principal, "team.deleted", tid)
        return Response(status_code=204)

    @app.put("/v1/organisations/{organisation_id}/teams/{team_id}/members/{user_id}")
    def add_team_member(
        organisation_id: str,
        team_id: str,
        user_id: str,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        oid, tid, uid = map(_parse_uuid, (organisation_id, team_id, user_id))
        _account_only(principal)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _org_admin(cur, oid)
            _team(cur, oid, tid)
            _person(cur, uid)
            cur.execute(
                "INSERT INTO team_members (team_id, user_id) VALUES (%s, %s) "
                "ON CONFLICT DO NOTHING",
                (tid, uid),
            )
            _audit(cur, principal, "team.member_added", f"{tid} {uid}")
        return {"team_id": tid, "user_id": uid}

    @app.delete(
        "/v1/organisations/{organisation_id}/teams/{team_id}/members/{user_id}", status_code=204
    )
    def remove_team_member(
        organisation_id: str,
        team_id: str,
        user_id: str,
        principal: Principal = Depends(get_principal),
    ) -> Response:
        oid, tid, uid = map(_parse_uuid, (organisation_id, team_id, user_id))
        _account_only(principal)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _org_admin(cur, oid)
            _team(cur, oid, tid)
            _lock_team(cur, tid)
            cur.execute("DELETE FROM team_members WHERE team_id = %s AND user_id = %s", (tid, uid))
            if not cur.rowcount:
                raise _not_found()
            _end_lost(cur, uid)
            _audit(cur, principal, "team.member_removed", f"{tid} {uid}")
        return Response(status_code=204)

    @app.put("/v1/organisations/{organisation_id}/teams/{team_id}/groups")
    def set_team_groups(
        organisation_id: str,
        team_id: str,
        body: TeamGroupsRequest,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        oid, tid = _parse_uuid(organisation_id), _parse_uuid(team_id)
        _account_only(principal)
        groups = sorted(set(body.groups))
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _org_admin(cur, oid)
            _team(cur, oid, tid)
            cur.execute(
                "DELETE FROM team_groups WHERE team_id = %s AND provider = %s", (tid, body.provider)
            )
            for group in groups:
                cur.execute(
                    "INSERT INTO team_groups (team_id, provider, group_name) VALUES (%s, %s, %s)",
                    (tid, body.provider, group),
                )
            _audit(cur, principal, "team.groups_set", tid)
        return {"team_id": tid, "provider": body.provider, "groups": groups}

    @app.get("/v1/projects/{project_id}/teams")
    def list_project_teams(
        project_id: str, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            cur.execute(
                "SELECT t.id, t.name, p.role FROM team_projects p JOIN teams t ON t.id = p.team_id "
                "WHERE p.project_id = %s ORDER BY t.name, t.id",
                (pid,),
            )
            rows = cur.fetchall()
        return {"items": [{"id": str(r["id"]), "name": r["name"], "role": r["role"]} for r in rows]}

    @app.put("/v1/projects/{project_id}/teams/{team_id}")
    def set_team_role(
        project_id: str,
        team_id: str,
        body: TeamRoleRequest,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid, tid = _parse_uuid(project_id), _parse_uuid(team_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            tx_lock(cur, "members", pid)
            _require_project_access(cur, principal, pid, action="admin")
            cur.execute(
                "SELECT 1 FROM projects WHERE id = %s AND organisation_id = csx_team_org(%s)",
                (pid, tid),
            )
            if cur.fetchone() is None:
                raise _not_found()
            cur.execute(
                "INSERT INTO team_projects (team_id, project_id, role) VALUES (%s, %s, %s) "
                "ON CONFLICT (team_id, project_id) DO UPDATE SET role = EXCLUDED.role",
                (tid, pid, body.role),
            )
            _end_lost(cur, *_lock_team(cur, tid))
            _audit(cur, principal, "team.role_set", tid, pid)
        return {"team_id": tid, "project_id": pid, "role": body.role}

    @app.delete("/v1/projects/{project_id}/teams/{team_id}", status_code=204)
    def remove_team_role(
        project_id: str, team_id: str, principal: Principal = Depends(get_principal)
    ) -> Response:
        pid, tid = _parse_uuid(project_id), _parse_uuid(team_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            tx_lock(cur, "members", pid)
            _require_project_access(cur, principal, pid, action="admin")
            cur.execute(
                "DELETE FROM team_projects WHERE team_id = %s AND project_id = %s", (tid, pid)
            )
            if not cur.rowcount:
                raise _not_found()
            cur.execute("SELECT user_id FROM team_members WHERE team_id = %s", (tid,))
            _end_lost(cur, *[str(r["user_id"]) for r in cur.fetchall()])
            _audit(cur, principal, "team.role_removed", tid, pid)
        return Response(status_code=204)

    # ---- the people of an organisation, and leaving -------------------------------------------
    def _last_admin() -> ApiError:
        return ApiError(
            409,
            "last_administrator",
            "Conflict",
            "This is the only administrator of the organisation. "
            "Make somebody else an administrator first.",
        )

    @app.get("/v1/organisations/{organisation_id}/people")
    def list_people(
        organisation_id: str, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        oid = _parse_uuid(organisation_id)
        _account_only(principal)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _org_admin(cur, oid)
            cur.execute("SELECT * FROM csx_org_people(%s)", (oid,))
            rows = cur.fetchall()
        return {
            "items": [
                {
                    "user_id": str(r["user_id"]),
                    "display_name": r["display_name"],
                    "administrator": r["administrator"],
                    "off": r["off"],
                }
                for r in rows
            ]
        }

    def _set_admin(principal: Principal, oid: str, uid: str, on: bool) -> None:
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _org_admin(cur, oid)
            _person(cur, uid)
            cur.execute("SELECT csx_org_set_admin(%s, %s, %s) AS said", (oid, uid, on))
            if cur.fetchone()["said"] == "last":
                raise _last_admin()
            _audit(cur, principal, f"organisation.admin_{'added' if on else 'removed'}", uid)

    @app.put("/v1/organisations/{organisation_id}/administrators/{user_id}")
    def add_administrator(
        organisation_id: str, user_id: str, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        oid, uid = _parse_uuid(organisation_id), _parse_uuid(user_id)
        _account_only(principal)
        _set_admin(principal, oid, uid, True)
        return {"user_id": uid, "administrator": True}

    @app.delete("/v1/organisations/{organisation_id}/administrators/{user_id}", status_code=204)
    def remove_administrator(
        organisation_id: str, user_id: str, principal: Principal = Depends(get_principal)
    ) -> Response:
        oid, uid = _parse_uuid(organisation_id), _parse_uuid(user_id)
        _account_only(principal)
        _set_admin(principal, oid, uid, False)
        return Response(status_code=204)

    def _take_out(cur: psycopg.Cursor[Any], principal: Principal, oid: str, uid: str) -> None:
        # The audit comes first: who leaves may not see the organisation afterwards.
        _audit(cur, principal, "organisation.person_removed", uid)
        _lock_organisation(cur, oid)
        cur.execute("SELECT csx_org_take_out(%s, %s) AS said", (oid, uid))
        said = cur.fetchone()["said"]
        if said == "last":
            raise _last_admin()
        if said == "not_in":
            raise _not_found()
        _end_lost(cur, uid)

    @app.delete("/v1/organisations/{organisation_id}/people/{user_id}", status_code=204)
    def remove_person(
        organisation_id: str, user_id: str, principal: Principal = Depends(get_principal)
    ) -> Response:
        oid, uid = _parse_uuid(organisation_id), _parse_uuid(user_id)
        _account_only(principal)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _org_admin(cur, oid)
            _take_out(cur, principal, oid, uid)
        return Response(status_code=204)

    @app.post("/v1/organisations/{organisation_id}/leave", status_code=204)
    def leave_organisation(
        organisation_id: str, principal: Principal = Depends(get_principal)
    ) -> Response:
        oid = _parse_uuid(organisation_id)
        _account_only(principal)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            cur.execute("SELECT csx_org_visible(%s) AS seen", (oid,))
            if not cur.fetchone()["seen"]:
                raise _not_found()
            _take_out(cur, principal, oid, principal.user_id)
        return Response(status_code=204)

    @app.patch("/v1/organisations/{organisation_id}/teams/{team_id}")
    def rename_team(
        organisation_id: str,
        team_id: str,
        body: NameRequest,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        oid, tid = _parse_uuid(organisation_id), _parse_uuid(team_id)
        _account_only(principal)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _org_admin(cur, oid)
            _team(cur, oid, tid)
            try:
                with cur.connection.transaction():
                    cur.execute("UPDATE teams SET name = %s WHERE id = %s", (body.name, tid))
            except psycopg.errors.UniqueViolation as exc:
                raise ApiError(409, "name_used", "Conflict", "A team has this name.") from exc
            _audit(cur, principal, "team.renamed", tid)
        return {"id": tid, "name": body.name}

    @app.post("/v1/projects/{project_id}/leave", status_code=204)
    def leave_project(project_id: str, principal: Principal = Depends(get_principal)) -> Response:
        pid = _parse_uuid(project_id)
        _account_only(principal)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            tx_lock(cur, "members", pid)
            _require_project_access(cur, principal, pid, action="read")
            cur.execute(
                "SELECT tp.role FROM team_projects tp JOIN team_members tm USING (team_id) "
                "WHERE tp.project_id = %s AND tm.user_id = %s",
                (pid, principal.user_id),
            )
            # Without a role from a team that may decide, the approvals of this person end.
            if not {r["role"] for r in cur.fetchall()} & RIGHTS["decide"]:
                end_approvals_of(cur, pid, principal.user_id)
            _audit(cur, principal, "member.left", principal.user_id, pid)
            cur.execute("SELECT csx_leave_project(%s) AS said", (pid,))
            said = cur.fetchone()["said"]
            if said == "last":
                raise ApiError(
                    409,
                    "last_owner",
                    "Conflict",
                    "A project keeps at least one Administrator. "
                    "Make somebody else an Administrator first.",
                )
            if said == "not_direct":
                raise ApiError(
                    409,
                    "from_a_team",
                    "Conflict",
                    "Your role comes from a team. Leave the team or the organisation instead.",
                )
        return Response(status_code=204)

    # ---- invitations ------------------------------------------------------------------------
    @app.post("/v1/projects/{project_id}/invitations", status_code=201)
    def invite(
        project_id: str, body: InviteRequest, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        code = "inv_" + secrets.token_hex(24)
        expires = utc_now() + timedelta(days=INVITATION_DAYS)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            # Only an owner invites, and no role is higher: nobody gives more than they have.
            _require_project_access(cur, principal, pid, action="admin")
            cur.execute(
                "INSERT INTO invitations (project_id, code_hash, role, created_by, expires_at) "
                "VALUES (%s, %s, %s, %s, %s) RETURNING id",
                (pid, hash_token(code), body.role, principal.user_id, expires),
            )
            iid = str(cur.fetchone()["id"])
            _audit(cur, principal, "invitation.created", iid, pid)
        return {"id": iid, "code": code, "role": body.role, "expires_at": expires.isoformat()}

    @app.get("/v1/projects/{project_id}/invitations")
    def list_invitations(
        project_id: str, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="admin")
            cur.execute(
                "SELECT id, role, expires_at, used_at, revoked_at FROM invitations "
                "WHERE project_id = %s ORDER BY created_at, id",
                (pid,),
            )
            rows = cur.fetchall()
        return {
            "items": [
                {
                    "id": str(r["id"]),
                    "role": r["role"],
                    "expires_at": r["expires_at"].isoformat(),
                    "used": r["used_at"] is not None,
                    "revoked": r["revoked_at"] is not None,
                }
                for r in rows
            ]
        }

    @app.delete("/v1/projects/{project_id}/invitations/{invitation_id}", status_code=204)
    def revoke_invitation(
        project_id: str, invitation_id: str, principal: Principal = Depends(get_principal)
    ) -> Response:
        pid, iid = _parse_uuid(project_id), _parse_uuid(invitation_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="admin")
            cur.execute(
                "UPDATE invitations SET revoked_at = coalesce(revoked_at, now()) "
                "WHERE project_id = %s AND id = %s",
                (pid, iid),
            )
            if not cur.rowcount:
                raise _not_found()
            _audit(cur, principal, "invitation.revoked", iid, pid)
        return Response(status_code=204)

    @app.post("/v1/invitations/accept")
    def accept_invitation(
        body: AcceptInvitationRequest, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        _account_only(principal)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            cur.execute("SELECT * FROM csx_accept_invitation(%s)", (hash_token(body.code),))
            row = cur.fetchone()
            # One answer for unknown, used, ended and taken back: a code tells nothing.
            if row is None:
                raise _not_found()
            pid = str(row["project_id"])
            _audit(cur, principal, "invitation.accepted", str(row["invitation_id"]), pid)
        return {"project_id": pid, "role": row["role"]}

    # ---- tokens for programs and signing out --------------------------------------------------
    @app.post("/v1/projects/{project_id}/automation-tokens", status_code=201)
    def create_automation_token(
        project_id: str,
        body: AutomationTokenRequest,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        _account_only(principal)
        plain, digest = generate_api_token()
        expires = clamp_token_expiry(body.days)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="admin")
            cur.execute(
                "SELECT csx_create_automation(%s, %s, %s, %s) AS id",
                (pid, body.name, digest, expires),
            )
            tid = str(cur.fetchone()["id"])
            _audit(cur, principal, "automation_token.created", tid, pid)
        return {
            "id": tid,
            "name": body.name,
            "token": plain,
            "role": "automation",
            "expires_at": expires.isoformat(),
        }

    @app.get("/v1/projects/{project_id}/automation-tokens")
    def list_automation_tokens(
        project_id: str, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="admin")
            cur.execute("SELECT * FROM csx_automation_tokens(%s)", (pid,))
            rows = cur.fetchall()
        return {
            "items": [
                {
                    "id": str(r["id"]),
                    "name": r["name"],
                    "expires_at": r["expires_at"].isoformat(),
                    "revoked": r["revoked_at"] is not None,
                }
                for r in rows
            ]
        }

    @app.delete("/v1/projects/{project_id}/automation-tokens/{token_id}", status_code=204)
    def revoke_automation_token(
        project_id: str, token_id: str, principal: Principal = Depends(get_principal)
    ) -> Response:
        pid, tid = _parse_uuid(project_id), _parse_uuid(token_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="admin")
            cur.execute("SELECT csx_end_automation(%s, %s) AS ended", (pid, tid))
            if not cur.fetchone()["ended"]:
                raise _not_found()
            _audit(cur, principal, "automation_token.revoked", tid, pid)
        return Response(status_code=204)

    @app.post("/v1/me/sign-out-everywhere")
    def sign_out_everywhere(principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        _account_only(principal)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _audit(cur, principal, "user.signed_out_everywhere", principal.user_id)
            cur.execute("SELECT csx_sign_out_everywhere() AS n")
            ended = cur.fetchone()["n"]
        return {"tokens_ended": ended}

    # ---- environments and rules ---------------------------------------------------------------
    @app.get("/v1/projects/{project_id}/environments")
    def list_environments(
        project_id: str, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            cur.execute(
                "SELECT account_hash, environment FROM account_environments "
                "WHERE project_id = %s ORDER BY account_hash",
                (pid,),
            )
            rows = cur.fetchall()
        return {
            "environments": list(governance.ENVIRONMENTS),
            "not_said": "production",
            "accounts": [dict(r) for r in rows],
        }

    @app.put("/v1/projects/{project_id}/environments/{account_hash}")
    def set_environment(
        project_id: str,
        account_hash: str,
        body: EnvironmentRequest,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        if not 16 <= len(account_hash) <= 128 or not account_hash.isalnum():
            raise ApiError(422, "validation_error", "Validation failed", "Unknown account.")
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="admin")
            cur.execute(
                "INSERT INTO account_environments (project_id, account_hash, environment) "
                "VALUES (%s, %s, %s) ON CONFLICT (project_id, account_hash) "
                "DO UPDATE SET environment = EXCLUDED.environment",
                (pid, account_hash, body.environment),
            )
            _audit(cur, principal, "environment.set", body.environment, pid)
        return {"account_hash": account_hash, "environment": body.environment}

    @app.get("/v1/projects/{project_id}/approval-rules")
    def get_rules(project_id: str, principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="read")
            rules = {env: governance.rule_of(cur, pid, env) for env in governance.ENVIRONMENTS}
            cur.execute(
                "SELECT environment, enabled, kinds, daily_limit, version FROM auto_rules "
                "WHERE project_id = %s ORDER BY environment",
                (pid,),
            )
            auto = [dict(r) for r in cur.fetchall()]
            cur.execute("SELECT enabled FROM emergency_settings WHERE project_id = %s", (pid,))
            emergency = cur.fetchone()
        return {
            "rules": rules,
            "automatic": auto,
            "emergency_path": bool(emergency and emergency["enabled"]),
        }

    @app.put("/v1/projects/{project_id}/approval-rules/{environment}")
    def set_rule(
        project_id: str,
        environment: str,
        body: ApprovalRuleRequest,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        if environment not in governance.ENVIRONMENTS:
            raise _not_found()
        try:
            frozen = governance.check_windows(body.frozen)
        except (ValueError, TypeError) as exc:
            raise ApiError(422, "validation_error", "Validation failed", str(exc)[:200]) from exc
        roles = sorted(set(body.roles))
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            tx_lock(cur, "fixes", pid)
            _require_project_access(cur, principal, pid, action="admin")
            cur.execute(
                """
                INSERT INTO approval_rules
                  (project_id, environment, approvals, roles, frozen, fresh_scan, changed_by)
                VALUES (%s, %s, %s, %s, %s::jsonb, %s, %s)
                ON CONFLICT (project_id, environment) DO UPDATE SET approvals = EXCLUDED.approvals,
                  roles = EXCLUDED.roles, frozen = EXCLUDED.frozen,
                  fresh_scan = EXCLUDED.fresh_scan, changed_by = EXCLUDED.changed_by,
                  version = approval_rules.version + 1
                """,
                (
                    pid,
                    environment,
                    body.approvals,
                    roles,
                    governance.as_json(frozen),
                    body.fresh_scan,
                    principal.user_id,
                ),
            )
            _audit(cur, principal, "approval_rule.set", environment, pid)
            saved = governance.rule_of(cur, pid, environment)
        return saved

    @app.put("/v1/projects/{project_id}/auto-approval/{environment}")
    def set_auto(
        project_id: str,
        environment: str,
        body: AutoApprovalRequest,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        if environment not in governance.ENVIRONMENTS:
            raise _not_found()
        if environment == "production":
            raise ApiError(409, "never_production", "Conflict", "Never for production.")
        kinds = sorted(set(body.kinds))
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            tx_lock(cur, "fixes", pid)
            _require_project_access(cur, principal, pid, action="admin")
            cur.execute(
                """
                INSERT INTO auto_rules
                  (project_id, environment, enabled, kinds, daily_limit, changed_by)
                VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (project_id, environment) DO UPDATE SET enabled = EXCLUDED.enabled,
                  kinds = EXCLUDED.kinds, daily_limit = EXCLUDED.daily_limit,
                  changed_by = EXCLUDED.changed_by, version = auto_rules.version + 1
                RETURNING environment, enabled, kinds, daily_limit, version
                """,
                (pid, environment, body.enabled, kinds, body.daily_limit, principal.user_id),
            )
            saved = dict(cur.fetchone())
            _audit(cur, principal, "auto_approval.set", environment, pid)
        return saved

    @app.put("/v1/projects/{project_id}/emergency")
    def set_emergency(
        project_id: str,
        body: EmergencySettingRequest,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        pid = _parse_uuid(project_id)
        with connect(require_db()) as conn, user_tx(conn, principal.user_id) as cur:
            _require_project_access(cur, principal, pid, action="admin")
            cur.execute(
                "INSERT INTO emergency_settings (project_id, enabled) VALUES (%s, %s) "
                "ON CONFLICT (project_id) DO UPDATE SET enabled = EXCLUDED.enabled",
                (pid, body.enabled),
            )
            _audit(cur, principal, "emergency.on" if body.enabled else "emergency.off", pid, pid)
        return {"enabled": body.enabled}
