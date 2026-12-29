"""Guard rules in the API: saving, switching, running on upload, and project separation."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from test_api_phase7 import (
    _ACCOUNT,
    _make_user_token,
    _run_alembic,
    _sample_snapshot,
    pg_api_env,
)

__all__ = ["pg_api_env"]
_WORDS = "No database may be publicly accessible"


def _snap(at: datetime, public: Any, read: str = "complete") -> dict[str, Any]:
    snap = _sample_snapshot(at, coverage={"rds:db_instances": read})
    snap["resources"] = [
        {
            "key": f"aws:{_ACCOUNT}:us-east-1:rds:db_instance:orders",
            "service": "rds",
            "resource_type": "db_instance",
            "aws_id": "orders",
            "region": "us-east-1",
            "name": "orders",
            "read": "rds:db_instances",
            "attributes": {"publicly_accessible": public},
        }
    ]
    return snap


def test_guard_rule_from_words_to_a_finding(pg_api_env: dict[str, Any]) -> None:  # noqa: F811
    client, owner_url = pg_api_env["client"], pg_api_env["owner_url"]
    _run_alembic(owner_url, "downgrade", "0003_finding_events_cascade")
    _run_alembic(owner_url, "upgrade", "head")
    _, ann = _make_user_token(owner_url, "Ann")
    bob_id, bob = _make_user_token(owner_url, "Bob")
    name = f"G-{uuid.uuid4().hex[:6]}"
    pid = client.post("/v1/projects", json={"name": name}, headers=ann).json()["id"]
    base = f"/v1/projects/{pid}"
    rules = f"{base}/guard/rules"
    start = datetime.now(UTC) - timedelta(hours=8)

    def upload(hour: int, public: Any, read: str = "complete") -> None:
        body = _snap(start + timedelta(hours=hour), public, read)
        res = client.post(f"{base}/snapshots", json=body, headers=ann)
        assert res.status_code == 201, res.text

    def state() -> list[str]:
        items = client.get(f"{base}/findings", headers=ann).json()["items"]
        return [f["state"] for f in items]

    # A question is not saved, a clear rule is saved but not on.
    unclear = client.post(rules, json={"words": "Databases must be public"}, headers=ann)
    assert (unclear.status_code, unclear.json()["code"]) == (422, "rule_unclear")
    read = client.post(f"{base}/guard/read", json={"words": _WORDS}, headers=ann).json()
    assert read["status"] == "rule" and "PubliclyAccessible is true" in read["rule"]["plain"]
    saved = client.post(rules, json={"words": _WORDS, "severity": "High"}, headers=ann)
    assert saved.status_code == 201, saved.text
    rid, digest = saved.json()["id"], saved.json()["policy_hash"]
    assert saved.json()["state"] == "verified"
    shown = client.get(f"{rules}/{rid}", headers=ann).json()["examples"]
    assert shown == saved.json()["examples"] and len(shown) >= 3
    upload(0, True)
    assert state() == []

    # Someone else sees nothing. A viewer may look, and not switch.
    assert client.get(rules, headers=bob).status_code == 404
    assert client.get(f"{rules}/{rid}", headers=bob).status_code == 404
    client.put(f"{base}/members/{bob_id}", json={"user_id": bob_id, "role": "viewer"}, headers=ann)
    assert len(client.get(rules, headers=bob).json()["items"]) == 1
    on = f"{rules}/{rid}/on"
    assert client.post(on, json={"policy_hash": digest}, headers=bob).status_code == 403
    assert client.post(rules, json={"words": _WORDS}, headers=bob).status_code == 403

    # Only the version that the person looked at can be switched on.
    assert client.post(on, json={"policy_hash": "0" * 64}, headers=ann).status_code == 409
    assert client.post(on, json={"policy_hash": digest}, headers=ann).json()["state"] == "on"
    tried = client.get(f"{rules}/{rid}/try", headers=ann).json()
    assert tried["breaches"] == 1 and state() == []

    upload(1, True)
    assert state() == ["open"]
    # A value that was not read, and a failed read, do not count as fixed.
    upload(2, None)
    assert state() == ["open"]
    assert client.get(f"{rules}/{rid}", headers=ann).json()["last_result"]["status"] == (
        "not_checked"
    )
    upload(3, True, "failed")
    assert state() == ["open"]
    upload(4, False)
    assert state() == ["fixed"]
    upload(5, True)
    assert state() == ["reopened"]
    replay = client.get(f"{rules}/{rid}/replay", headers=ann).json()
    assert (replay["snapshots"], replay["alerts"]) == (6, 2)

    # Off, or changed: the finding is closed, not fixed, and a change is not on.
    fid = client.get(f"{base}/findings", headers=ann).json()["items"][0]["id"]
    hide = {"reason": "known", "expires_at": (datetime.now(UTC) + timedelta(days=9)).isoformat()}
    assert client.post(f"{base}/findings/{fid}/suppress", json=hide, headers=ann).is_success
    assert client.post(f"{rules}/{rid}/off", headers=ann).json()["state"] == "off"
    assert state() == ["closed"]
    again = client.post(f"{base}/findings/{fid}/suppress", json=hide, headers=ann)
    assert again.json()["code"] == "already_closed"
    client.post(on, json={"policy_hash": digest}, headers=ann)
    upload(6, True)
    assert state() == ["reopened"]
    new = client.put(
        f"{rules}/{rid}", json={"words": "All databases must be encrypted"}, headers=ann
    ).json()
    assert (new["state"], new["version"], state()) == ("verified", 2, ["closed"])
    assert client.post(on, json={"policy_hash": digest}, headers=ann).status_code == 409
    notes = client.get(f"{base}/guard/conflicts", headers=ann).json()["notes"]
    assert [n["kind"] for n in notes] == ["not_checked"]

    # An uploaded finding cannot pretend to come from a guard rule.
    fake = _snap(start + timedelta(hours=7), True)
    fake["findings"] = [
        {
            "resource_key": fake["resources"][0]["key"],
            "rule": f"guard_rule:{rid}",
            "cause": "x",
            "severity": "Low",
            "required_reads": ["rds:db_instances"],
        }
    ]
    assert client.post(f"{base}/snapshots", json=fake, headers=ann).status_code == 400
    assert client.delete(f"{rules}/{rid}", headers=ann).status_code == 204
    # The migration goes down and up again while findings of a rule are stored.
    assert state() == ["closed"]
    _run_alembic(owner_url, "downgrade", "0003_finding_events_cascade")
    _run_alembic(owner_url, "upgrade", "head")
    assert state() == []
    assert client.delete(base, headers=ann).status_code == 204


def test_a_choice_is_checked_like_words(pg_api_env: dict[str, Any]) -> None:  # noqa: F811
    client = pg_api_env["client"]
    _, ann = _make_user_token(pg_api_env["owner_url"], "Ann")
    name = f"G-{uuid.uuid4().hex[:6]}"
    pid = client.post("/v1/projects", json={"name": name}, headers=ann).json()["id"]
    url = f"/v1/projects/{pid}/guard/rules"

    def save(template: str, params: dict[str, Any]) -> int:
        body = {"words": "my choice", "template": template, "params": params}
        return int(client.post(url, json=body, headers=ann).status_code)

    assert save("max_hours", {"hours": 6}) == 201
    for template, params in (
        ("max_hours", {}),
        ("max_hours", {"hours": -1}),
        ("max_hours", {"hours": "six"}),
        ("max_hours", {"hours": [6]}),
        ("max_hours", {"hours": 6, "actions": ["stop"]}),
        ("max_instance_type", {"allowed_types": [{"a": 1}]}),
        ("no_open_port", {"port": 99999}),
        ("name_matches_pattern", {"pattern": "(a+)+$"}),
        ("max_hours", {"hours": 6, "only_ids": []}),
        ("max_hours", {"hours": 6, "only_ids": [5]}),
        ("nothing", {}),
    ):
        assert save(template, params) == 400, (template, params)
