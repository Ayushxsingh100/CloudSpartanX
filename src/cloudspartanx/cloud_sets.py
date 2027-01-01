"""Connections of Azure and Google Cloud in the same scan as those of AWS (second day, E-01).

An account that cannot be read is a part of the set all the same, with every read failed. It is
never left out, and it never stops the next one.
"""

from __future__ import annotations

import hashlib
import hmac
from pathlib import Path
from typing import Any

from cloudspartanx import azure_client, clock, gcp_client
from cloudspartanx.connections import Connection
from cloudspartanx.identity import load_or_create_hash_key
from cloudspartanx.problems import title
from cloudspartanx.snapshot import SNAPSHOT_SCHEMA, write_snapshot

CLOUD_NAMES = {"azure": "Azure", "gcp": "Google Cloud"}


def _simulated(cloud: str) -> bool:
    module = azure_client if cloud == "azure" else gcp_client
    return module.simulated_server() is not None


def _client(conn: Connection, fake: bool) -> Any:
    """The client of one connection. With --fake only a server on this computer is asked."""
    if fake and not _simulated(conn.cloud):
        raise ValueError(f"--fake never signs in at {CLOUD_NAMES[conn.cloud]}")
    module = azure_client if conn.cloud == "azure" else gcp_client
    return module.client_for(conn.account or "")


def _not_read(conn: Connection, why: str) -> dict[str, Any]:
    """The snapshot of an account nothing was read of: the server must not keep an older one."""
    # The same hash as a scan of this account has.
    of = conn.account or ""
    word = of.lower() if conn.cloud == "azure" else f"gcp:{of}"
    digest = hmac.new(load_or_create_hash_key(), word.encode(), hashlib.sha256).hexdigest()
    return {
        "schema": SNAPSHOT_SCHEMA,
        "cloud": conn.cloud,
        "captured_at": clock.utc_now().isoformat(),
        "account_hash": digest,
        "account_last4": of[-4:],
        "region": "all",
        "coverage": {"scan:account": "failed"},
        "resources": [],
        "not_checked": [f"{conn.name}: {why}"],
        "findings": [],
    }


def scan_connection(conn: Connection, *, fake: bool) -> tuple[dict[str, Any], str]:
    """(the snapshot, why the account does not work or "")."""
    try:
        client = _client(conn, fake)
        if conn.cloud == "azure":
            from cloudspartanx.azure_scan import scan_azure

            snapshot = scan_azure(client)
        else:
            from cloudspartanx.gcp_scan import scan_gcp

            snapshot = scan_gcp(client)
    except (
        ValueError,
        OSError,
        azure_client.AzureError,
        azure_client.AzureRefusedError,
        gcp_client.GcpError,
        gcp_client.GcpRefusedError,
    ) as exc:  # the words of these are ours and hold no secret
        return _not_read(conn, str(exc)), str(exc)
    return snapshot, ""


def state_of(snapshot: dict[str, Any]) -> str:
    states = set(snapshot["coverage"].values())
    if states == {"complete"}:
        return "complete"
    return "partial" if "complete" in states else "failed"


def scan_set_of(conn: Connection, out_dir: Path, *, fake: bool) -> dict[str, Any]:
    """The part of one connection, in the form of a scan set."""
    snapshot, error = scan_connection(conn, fake=fake)
    name = f"{conn.cloud}-{snapshot['account_hash'][:16]}.json"
    path = write_snapshot(snapshot, out_dir / name)
    entry = {
        "account_hash": snapshot["account_hash"],
        "account_last4": snapshot["account_last4"],
        "cloud": conn.cloud,
        "connection": conn.name,
        "region": "all",
        "state": state_of(snapshot),
        "snapshot_file": name,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
    }
    if entry["state"] == "failed":
        entry["error"] = error or "nothing could be read"
    names = {r["key"]: r["name"] for r in snapshot["resources"]}
    findings = [
        {
            "account_last4": snapshot["account_last4"],
            "account_hash": snapshot["account_hash"],
            "cloud": conn.cloud,
            "region": "all",
            "resource_key": found["resource_key"],
            "name": names.get(found["resource_key"], ""),
            "finding_type": found["rule"],
            "cause": found["cause"],
            "severity": found["severity"],
            "description": f"{title(found['rule'])}: "
            f"{names.get(found['resource_key'], '')} ({found['cause']})",
        }
        for found in snapshot["findings"]
    ]
    not_checked = [f"{conn.name}: {line}" for line in snapshot["not_checked"]]
    return {"entries": [entry], "not_checked": not_checked, "findings": findings}


def check(conn: Connection, *, fake: bool) -> dict[str, Any]:
    """``connect check`` for one connection of Azure or Google, in the form of AWS."""
    result: dict[str, Any] = {
        "name": conn.name,
        "cloud": conn.cloud,
        "state": "off",
        "note": "",
        "account_last4": None,
        "refused": [],
        "not_tested": [],
        "error": None,
    }
    if not conn.enabled:
        return result
    try:
        client = _client(conn, fake)
    except Exception as exc:
        return {**result, "state": "broken", "error": str(exc)}
    if conn.cloud == "azure":
        from cloudspartanx.azure_cli import try_reads
    else:
        from cloudspartanx.gcp_cli import try_reads
    told = try_reads(client)
    refused = sorted(r for r, said in told.items() if said in ("refused", "off"))
    failed = sorted(r for r, said in told.items() if said.startswith("failed"))
    not_tried = sorted(r for r, said in told.items() if said.startswith("not tried"))
    state = "limited" if refused or failed else "ready"
    if len(failed) + len(not_tried) == len(told):
        state = "broken"
    return {
        **result,
        "state": state,
        "account_last4": (conn.account or "")[-4:],
        "refused": refused,
        "not_tested": sorted(not_tried + failed),
        "error": "nothing answered" if state == "broken" else None,
    }
