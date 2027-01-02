"""``cloudspartanx gcp``: what the product reads of Google Cloud, and how to allow it."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from cloudspartanx.azure_cli import report, write_cloud_scan_set
from cloudspartanx.finding_states import Store
from cloudspartanx.gcp_client import (
    READS,
    GcpClient,
    GcpError,
    GcpOffError,
    GcpRefusedError,
    client_for,
    project_id,
    simulated_server,
    url_of,
)
from cloudspartanx.gcp_scan import scan_gcp
from cloudspartanx.snapshot import write_snapshot

_ROLE = "cloudspartanxReader"


def add_parser(sub: Any) -> None:
    gcp = sub.add_parser("gcp", help="Read access to Google Cloud")
    what = gcp.add_subparsers(dest="gcp_command", required=True)
    what.add_parser("reads", help="Every request the product may send to Google Cloud")
    connect = what.add_parser("connect", help="Allow the reading, and try it")
    step = connect.add_subparsers(dest="step", required=True)
    step.add_parser("template", help="A role with exactly the read rights, and how to make it")
    check = step.add_parser("check", help="Try each read and say which one is refused")
    check.add_argument("--project", required=True, help="id of the project")
    gcp.set_defaults(func=run_gcp)


def reads_text() -> str:
    lines = ["Only GET, only to these addresses and paths of your project:"]
    for name, read in READS.items():
        lines.append(f"  {name:28} https://{read.host}{read.path}")
    return "\n".join(lines)


def template_text() -> str:
    role = {
        "title": "CloudSpartanX reader",
        "description": "Only the reads that CloudSpartanX uses. No key or secret, no change.",
        "stage": "GA",
        "includedPermissions": sorted({read.right for read in READS.values()}),
    }
    here = "<project-id>"
    services = " ".join(sorted({read.host for read in READS.values()}))
    member = "--member=<who-scans>"
    return f"""Save this as csx-reader.json:

{json.dumps(role, indent=2)}

Then, with the Google Cloud command line, signed in as somebody who may give roles:

  gcloud services enable {services} --project={here}
  gcloud iam roles create {_ROLE} --project={here} --file=csx-reader.json
  gcloud projects add-iam-policy-binding {here} {member} --role=projects/{here}/roles/{_ROLE}

Sign in for a short time. A key file is not accepted:

  gcloud auth application-default login

Then try it: cloudspartanx gcp connect check --project {here}"""


def _first_thing(page: dict[str, Any], inside: str) -> tuple[str, dict[str, Any]] | None:
    """The first zone and thing of an answer that is sorted by zone."""
    items = page.get("items")
    for scope, held in sorted(items.items()) if isinstance(items, dict) else []:
        things = held.get(inside) if isinstance(held, dict) else None
        if things and isinstance(things[0], dict):
            return scope, things[0]
    return None


def _names_of(read: str, found: dict[str, dict[str, Any]]) -> dict[str, str] | str:
    """The names a read of one thing needs, or why there are none."""
    if read == "compute:effective_firewalls":
        first = _first_thing(found.get("compute:instances", {}), "instances")
        if not first:
            return "not tried (no server was listed, so its firewalls cannot be asked for)"
        return {"zone": first[0].split("/")[-1], "instance": str(first[1].get("name", ""))}
    if read == "storage:bucket_rights":
        buckets = found.get("storage:buckets", {}).get("items")
        if not buckets or not isinstance(buckets[0], dict):
            return "not tried (no bucket was listed, so its rights cannot be asked for)"
        return {"bucket": str(buckets[0].get("name", ""))}
    return {}


def try_reads(client: GcpClient) -> dict[str, str]:
    """Each read once: ``ok``, ``refused``, ``off``, ``failed (...)`` or ``not tried (...)``."""
    told: dict[str, str] = {}
    found: dict[str, dict[str, Any]] = {}
    of_one_thing = ("compute:effective_firewalls", "storage:bucket_rights")
    for read in sorted(READS, key=lambda name: name in of_one_thing):
        names = _names_of(read, found)
        if isinstance(names, str):
            told[read] = names
            continue
        try:
            found[read] = client.page(url_of(read, client.project, **names))
            told[read] = "ok"
        except GcpOffError:
            told[read] = "off"
        except GcpError as exc:
            told[read] = "refused" if exc.status in (401, 403) else f"failed ({exc})"
        except GcpRefusedError as exc:
            told[read] = f"failed ({exc})"
    return {read: told[read] for read in READS}


def watch_scan(asked: list[str]) -> Callable[[Path], Path]:
    """For ``watch --gcp``: one round reads each project into a scan set."""
    if not asked:
        raise ValueError("--gcp needs --gcp-project")
    clients = [client_for(value) for value in dict.fromkeys(map(project_id, asked))]

    def scan(folder: Path) -> Path:
        snapshots = [scan_gcp(client) for client in clients]
        return write_cloud_scan_set("gcp", snapshots, folder)

    return scan


def run_gcp(args: argparse.Namespace) -> int:
    if args.gcp_command == "reads":
        print(reads_text())
        return 0
    if args.step == "template":
        print(template_text())
        return 0
    try:
        client = client_for(args.project)
    except (GcpError, GcpRefusedError) as exc:
        text = str(exc) if "Next:" in str(exc) else f"{exc} Next: give the id of the project."
        print(f"Error: {text}", file=sys.stderr)
        return 3
    where = "Simulated Google Cloud" if simulated_server() else "Google Cloud"
    print(f"{where}, project {client.project}:")
    told = try_reads(client)
    for read, result in told.items():
        print(f"  {read:28} {result}")
    if all(result == "ok" for result in told.values()):
        print("Every read works.")
        return 0
    if all(result == "ok" or result.startswith("not tried") for result in told.values()):
        print("Nothing was refused. What was not tried has nothing to be asked about yet.")
        return 2
    print("Next: switch on what is off, give the role of `gcp connect template`, then check again.")
    return 2


def run_scan(args: argparse.Namespace) -> int:
    """``scan --gcp``: read each project and write what is there."""
    # Options of the other scans. Taking one and doing nothing with it would mislead.
    of_others = "code profile region all_regions connections state state_s3 findings_out json"
    for name in [*of_others.split(), "guard_rules", "tags", "subscription", "disks_need_own_key"]:
        if getattr(args, name):
            option = "--" + name.replace("_", "-")
            print(f"Error: {option} is not for --gcp", file=sys.stderr)
            return 3
    asked = list(dict.fromkeys(args.project or []))
    if not asked or not (args.out or args.snapshot_out):
        print("Error: --gcp needs --project, and --snapshot-out or --out", file=sys.stderr)
        return 3
    if len(asked) > 1 and not args.out:
        print("Error: with more than one project give --out FOLDER", file=sys.stderr)
        return 3
    try:  # every id is looked at before the first request
        for value in asked:
            project_id(value)
        clients = [client_for(value) for value in asked]
    except (GcpError, GcpRefusedError) as exc:
        text = str(exc) if "Next:" in str(exc) else f"{exc} Next: gcp connect check."
        print(f"Error: {text}", file=sys.stderr)
        return 3
    complete = True
    for client in clients:
        snapshot = scan_gcp(client)  # a read that fails is said in the snapshot, not raised
        if args.out:
            name = f"gcp-{snapshot['account_last4']}-{snapshot['account_hash'][:8]}.json"
            path = Path(args.out) / name
        else:
            path = Path(args.snapshot_out)
        write_snapshot(snapshot, path)
        if args.data:  # the states of findings on this computer
            store = Store(Path(args.data))
            store.apply_scan(snapshot)
            store.save()
        where = "Simulated Google Cloud" if simulated_server() else "Google Cloud"
        complete = report(snapshot, path, f"{where}, project {client.project}") and complete
    if not complete:
        print("Next: look at what was not checked. `gcp connect check` tries every read.")
        return 2
    return 0
