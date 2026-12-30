"""Phase 14 in the API: old data after an update, large snapshots, and no open door."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from typing import Any

import pytest
from fastapi.routing import APIRoute
from test_api_phase7 import _make_user_token, _run_alembic, _sample_snapshot, pg_api_env

from cloudspartanx_api.admin import broken_audit_chains, create_user
from cloudspartanx_api.config import MAX_REQUEST_BYTES, MAX_SNAPSHOT_BYTES
from cloudspartanx_api.db import append_audit_event, connect

__all__ = ["pg_api_env"]


def test_an_update_from_phase_6_keeps_the_data() -> None:
    url = os.environ.get("CSX_TEST_DATABASE_URL", "")
    if not url:
        pytest.skip("CSX_TEST_DATABASE_URL not set")
    _run_alembic(url, "downgrade", "base")
    _run_alembic(url, "upgrade", "0001")
    user, _ = create_user(url, "Old user")
    with connect(url) as conn, conn.transaction(), conn.cursor() as cur:
        cur.execute("INSERT INTO projects (name) VALUES ('Old project') RETURNING id")
        project = str(cur.fetchone()["id"])
        cur.execute("INSERT INTO members VALUES (%s, %s, 'owner')", (project, user))
        for action in ("project.created", "project.renamed"):
            append_audit_event(cur, project_id=project, actor_id=user, action=action)
    _run_alembic(url, "upgrade", "head")
    with connect(url) as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT p.name, m.role, u.display_name FROM projects p "
            "JOIN members m ON m.project_id = p.id JOIN users u ON u.id = m.user_id"
        )
        assert [tuple(r.values()) for r in cur.fetchall()] == [("Old project", "owner", "Old user")]
        assert broken_audit_chains(url) == (2, [])
        # The owner of the database can change an event, but the check sees it.
        cur.execute("ALTER TABLE audit_events DISABLE TRIGGER USER")
        cur.execute("UPDATE audit_events SET action = 'x' WHERE action = 'project.created'")
        cur.execute("ALTER TABLE audit_events ENABLE TRIGGER USER")
        conn.commit()
    assert broken_audit_chains(url) == (2, [project])
    _run_alembic(url, "downgrade", "base")
    _run_alembic(url, "upgrade", "head")


def test_every_route_needs_a_token(pg_api_env: dict[str, Any]) -> None:  # noqa: F811
    client = pg_api_env["client"]
    open_routes, asked = set(), 0
    for route in client.app.routes:
        if not isinstance(route, APIRoute):
            continue
        path = route.path
        for name in route.param_convertors:
            path = path.replace(f"{{{name}}}", "00000000-0000-4000-8000-000000000000")
        for method in route.methods:
            asked += 1
            if client.request(method, path).status_code != 401:
                open_routes.add(route.path)
    assert asked > 40
    assert open_routes == {"/healthz", "/readyz"}


def test_only_a_snapshot_may_be_larger_than_1_mb(
    pg_api_env: dict[str, Any],  # noqa: F811
) -> None:
    client, (_, ann) = pg_api_env["client"], _make_user_token(pg_api_env["owner_url"], "Ann")
    pid = client.post("/v1/projects", json={"name": "large"}, headers=ann).json()["id"]
    snap = _sample_snapshot(datetime.now(UTC), vpcs=[f"vpc-{i}" for i in range(4000)])
    assert MAX_REQUEST_BYTES < len(json.dumps(snap)) < MAX_SNAPSHOT_BYTES
    made = client.post(f"/v1/projects/{pid}/snapshots", json=snap, headers=ann)
    assert made.status_code == 201, made.text
    where = f"/v1/projects/{pid}/resources?snapshot_id={made.json()['id']}&limit=100"
    assert len(client.get(where, headers=ann).json()["items"]) == 100
    for path, size in (("snapshots", MAX_SNAPSHOT_BYTES), ("runs", MAX_REQUEST_BYTES)):
        body = b" " * (size + 1)
        answer = client.post(f"/v1/projects/{pid}/{path}", content=body, headers=ann)
        assert answer.status_code == 413
