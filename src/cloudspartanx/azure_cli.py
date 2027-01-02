"""``cloudspartanx azure``: what the product reads of Azure, and how to allow it."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from cloudspartanx import clock
from cloudspartanx.azure_client import (
    HOST,
    READS,
    AzureClient,
    AzureError,
    AzureRefusedError,
    client_for,
    simulated_server,
    subscription_id,
    url_of,
)
from cloudspartanx.azure_scan import scan_azure
from cloudspartanx.finding_states import Store
from cloudspartanx.scan_set import SCAN_SET_SCHEMA, write_scan_set
from cloudspartanx.snapshot import write_snapshot

# A list of the servers, and the rules that can only be asked for one server.
_UNDER = {"sql:firewall_rules": "sql:servers", "postgresql:firewall_rules": "postgresql:servers"}


def add_parser(sub: Any) -> None:
    azure = sub.add_parser("azure", help="Read access to Azure")
    what = azure.add_subparsers(dest="azure_command", required=True)
    what.add_parser("reads", help="Every request the product may send to Azure")
    connect = what.add_parser("connect", help="Allow the reading, and try it")
    step = connect.add_subparsers(dest="step", required=True)
    step.add_parser("template", help="A role with exactly the read rights, and how to make it")
    check = step.add_parser("check", help="Try each read and say which one is refused")
    check.add_argument("--subscription", required=True, help="id of the subscription")
    azure.set_defaults(func=run_azure)


def reads_text() -> str:
    lines = [f"Only GET, only to https://{HOST}, and only these paths of your subscription:"]
    for name, read in READS.items():
        lines.append(f"  {name:32} {read.path}  (version {read.version})")
    return "\n".join(lines)


def template_text() -> str:
    role = {
        "Name": "CloudSpartanX reader",
        "IsCustom": True,
        "Description": "Only the reads that CloudSpartanX uses. No key or secret, no change.",
        "Actions": sorted({read.right for read in READS.values()}),
        "NotActions": [],
        "DataActions": [],
        "NotDataActions": [],
        "AssignableScopes": ["/subscriptions/<subscription-id>"],
    }
    here = "<subscription-id>"
    assign = 'az role assignment create --assignee <who-scans> --role "CloudSpartanX reader"'
    return f"""Save this as csx-reader.json, with your subscription id in place of {here}:

{json.dumps(role, indent=2)}

Then, with the Azure command line, signed in as somebody who may give roles:

  az role definition create --role-definition @csx-reader.json
  {assign} --scope /subscriptions/{here}

Then try it: cloudspartanx azure connect check --subscription {here}"""


def _first_page(client: AzureClient, read: str, **names: str) -> list[dict[str, Any]]:
    return client.page(url_of(read, client.subscription, **names))[0]


def try_reads(client: AzureClient) -> dict[str, str]:
    """Each read once: ``ok``, ``refused``, ``failed (...)`` or ``not tried (...)``."""
    told: dict[str, str] = {}
    found: dict[str, list[dict[str, Any]]] = {}
    for read in sorted(READS, key=lambda name: name in _UNDER):
        names = {}
        if read in _UNDER:
            servers = found.get(_UNDER[read])
            parts = str((servers or [{}])[0].get("id", "")).split("/")
            if len(parts) < 9:
                told[read] = "not tried (no server was listed, so its rules cannot be asked for)"
                continue
            names = {"group": parts[4], "server": parts[8]}
        try:
            found[read] = _first_page(client, read, **names)
            told[read] = "ok"
        except AzureError as exc:
            if exc.status in (401, 403):
                told[read] = "refused"
            else:
                told[read] = f"failed ({exc})"
        except AzureRefusedError as exc:
            told[read] = f"failed ({exc})"
    return {read: told[read] for read in READS}


def report(snapshot: dict[str, Any], path: Path, title: str) -> bool:
    """Say what was read of one account. True when all of it was."""
    print(f"{title} (read-only):")
    for read, state in snapshot["coverage"].items():
        if "/" in read and state == "complete":  # a zone or region that answered
            continue
        count = sum(r["read"] == read for r in snapshot["resources"])
        print(f"  {read:32} {state:9} {count}")
    complete = all(state == "complete" for state in snapshot["coverage"].values())
    if not complete:
        missing = [r for r, state in snapshot["coverage"].items() if state != "complete"]
        print(f"Missing (unknown, not clean): {', '.join(missing)}")
    names = {r["key"]: r["name"] for r in snapshot["resources"]}
    print(f"Problems: {len(snapshot['findings'])}")
    for finding in snapshot["findings"]:
        name = names.get(finding["resource_key"], "")
        print(f"  {finding['severity']:8} {finding['rule']} {finding['cause']} {name}")
    if snapshot["not_checked"]:
        print("Not checked (unknown, not clean):")
        for line in snapshot["not_checked"]:
            print(f"  {line}")
    print(f"Written: {path}")
    return complete and not snapshot["not_checked"]


def run_scan(args: argparse.Namespace) -> int:
    """``scan --azure``: read each subscription and write what is there."""
    # Options of the AWS scan. Taking one and doing nothing with it would mislead.
    of_aws = "code profile region all_regions connections state state_s3 findings_out json"
    for name in [*of_aws.split(), "guard_rules", "tags", "project"]:
        if getattr(args, name):
            option = "--" + name.replace("_", "-")
            print(f"Error: {option} is not for --azure", file=sys.stderr)
            return 3
    asked = args.subscription or []
    if not asked or not (args.out or args.snapshot_out):
        print("Error: --azure needs --subscription, and --snapshot-out or --out", file=sys.stderr)
        return 3
    try:  # every id is looked at before the first request
        subscriptions = list(dict.fromkeys(subscription_id(value) for value in asked))
        if len(subscriptions) > 1 and not args.out:
            print("Error: with more than one subscription give --out FOLDER", file=sys.stderr)
            return 3
        clients = [client_for(value) for value in subscriptions]
    except (AzureError, AzureRefusedError) as exc:
        print(f"Error: {exc} Next: azure connect check.", file=sys.stderr)
        return 3
    complete = True
    for client in clients:
        snapshot = scan_azure(
            client, own_key=args.disks_need_own_key
        )  # a read that fails is said in the snapshot, not raised
        if args.out:
            name = f"azure-{snapshot['account_last4']}-{snapshot['account_hash'][:8]}.json"
            path = Path(args.out) / name
        else:
            path = Path(args.snapshot_out)
        write_snapshot(snapshot, path)
        if args.data:  # the states of findings on this computer
            store = Store(Path(args.data))
            store.apply_scan(snapshot)
            store.save()
        where = "Simulated Azure" if simulated_server() else "Azure"
        title = f"{where}, subscription ...{snapshot['account_last4']}"
        complete = report(snapshot, path, title) and complete
    if not complete:
        print("Next: look at what was not checked. `azure connect check` tries every read.")
        return 2
    return 0


def watch_scan(asked: list[str]) -> Callable[[Path], Path]:
    """For ``watch --azure``: one round reads each subscription into a scan set."""
    if not asked:
        raise ValueError("--azure needs --subscription")
    clients = [client_for(value) for value in dict.fromkeys(map(subscription_id, asked))]

    def scan(folder: Path) -> Path:
        return write_cloud_scan_set("azure", [scan_azure(client) for client in clients], folder)

    return scan


def write_cloud_scan_set(cloud: str, snapshots: list[dict[str, Any]], folder: Path) -> Path:
    """One scan set of the accounts of a cloud that has no regions to tell apart."""
    entries = []
    for snapshot in snapshots:
        name = f"{cloud}-{snapshot['account_hash'][:16]}.json"
        path = write_snapshot(snapshot, folder / name)
        complete = all(v == "complete" for v in snapshot["coverage"].values())
        entries.append(
            {
                "account_hash": snapshot["account_hash"],
                "account_last4": snapshot["account_last4"],
                "region": "all",
                "state": "complete" if complete else "partial",
                "snapshot_file": name,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            }
        )
    index = {"schema": SCAN_SET_SCHEMA, "captured_at": clock.utc_now().isoformat()}
    return write_scan_set({**index, "entries": entries, "findings": []}, folder)


def run_azure(args: argparse.Namespace) -> int:
    if args.azure_command == "reads":
        print(reads_text())
        return 0
    if args.step == "template":
        print(template_text())
        return 0
    try:
        client = client_for(args.subscription)
    except (AzureError, AzureRefusedError) as exc:
        print(f"Error: {exc} Next: give the id of the subscription.", file=sys.stderr)
        return 3
    where = "Simulated Azure" if simulated_server() else "Azure"
    print(f"{where}, subscription ...{client.subscription[-4:]}:")
    told = try_reads(client)
    for read, result in told.items():
        print(f"  {read:32} {result}")
    if all(result == "ok" for result in told.values()):
        print("Every read works.")
        return 0
    if all(result == "ok" or result.startswith("not tried") for result in told.values()):
        print("Nothing was refused. What was not tried has nothing to be asked about yet.")
        return 2
    print("Next: give the role of `azure connect template`, then check again.")
    return 2
