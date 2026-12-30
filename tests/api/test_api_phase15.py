"""Phase 15: ``upload`` sends a scan set, and ``/accounts`` gives the state of each part."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from test_api_phase7 import _make_user_token, pg_api_env  # noqa: F401

from cloudspartanx.api_client import ApiClient, ApiClientError
from cloudspartanx.cli import main
from cloudspartanx.scan_set import SCAN_SET_SCHEMA, write_scan_set

_HOME, _AWAY = "b" * 64, "c" * 64


def _scan_set(folder: Path) -> Path:
    """Two parts that were read (one outside the home region), one that failed, one that is off."""
    now = datetime.now(UTC).isoformat()
    entries: list[dict[str, Any]] = []
    for account, last4, region, coverage in (
        (_HOME, "1111", "us-east-1", {"ec2:vpcs": "complete", "s3:buckets": "complete"}),
        (_HOME, "1111", "eu-west-1", {"ec2:vpcs": "complete", "s3:buckets": "not_asked"}),
        (_AWAY, "2222", "us-east-1", {"ec2:vpcs": "partial"}),
    ):
        snapshot = {
            "schema": "cloudspartanx-snapshot-1",
            "captured_at": now,
            "account_hash": account,
            "account_last4": last4,
            "region": region,
            "coverage": coverage,
            "resources": [],
            "not_checked": [],
            "findings": [],
        }
        file = folder / "snapshots" / f"{last4}-{region}.json"
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(json.dumps(snapshot), encoding="utf-8")
        entries.append(
            {
                "account_hash": account,
                "account_last4": last4,
                "region": region,
                "state": "read",
                "snapshot_file": f"snapshots/{file.name}",
                "sha256": hashlib.sha256(file.read_bytes()).hexdigest(),
            }
        )
    for region, state in (("ap-south-1", "failed"), ("sa-east-1", "off")):
        entries.append(
            {"account_hash": _HOME, "account_last4": "1111", "region": region, "state": state}
        )
    index = {"schema": SCAN_SET_SCHEMA, "captured_at": now, "entries": entries, "findings": []}
    return write_scan_set(index, folder)


def test_upload_scan_set_and_states(
    pg_api_env: dict[str, Any],  # noqa: F811
    tmp_path: Path,
    monkeypatch: Any,
    capsys: Any,
) -> None:
    client: TestClient = pg_api_env["client"]
    _, headers = _make_user_token(pg_api_env["owner_url"], "ScanSet")
    project = client.post(
        "/v1/projects", json={"name": f"S-{uuid.uuid4().hex[:6]}"}, headers=headers
    ).json()["id"]

    def call(_self: ApiClient, method: str, path: str, body: Any = None) -> dict[str, Any]:
        answer = client.request(
            method,
            f"/v1/projects/{project}{path}",
            content=json.dumps(body),
            headers={**headers, "Content-Type": "application/json"},
        )
        if answer.status_code >= 300:
            raise ApiClientError(f"the server said {answer.status_code}: {answer.text}")
        return dict(answer.json())

    # Only the way to the server is changed: the test client instead of a network socket.
    monkeypatch.setattr(ApiClient, "call", call)
    monkeypatch.setenv("CSX_API_URL", "http://127.0.0.1:8000")
    monkeypatch.setenv("CSX_API_TOKEN", "given-by-the-test-client")

    index = _scan_set(tmp_path / "set")
    code = main(["upload", "--project", project, "--scan-set", str(index)])
    said = capsys.readouterr()

    assert code == 2, said.err  # one part is off and cannot be sent
    assert "Not sent: account ...1111, sa-east-1" in said.out
    listed = client.get(f"/v1/projects/{project}/accounts", headers=headers).json()["items"]
    states = {(item["account_hash"], item["region"]): item["state"] for item in listed}
    assert states == {
        (_HOME, "us-east-1"): "fresh",
        (_HOME, "eu-west-1"): "fresh",
        (_AWAY, "us-east-1"): "partial",
        (_HOME, "ap-south-1"): "partial",
    }
    complete = {(item["account_hash"], item["region"]): item["is_complete"] for item in listed}
    assert complete[(_HOME, "eu-west-1")] is True
    assert complete[(_HOME, "ap-south-1")] is False
