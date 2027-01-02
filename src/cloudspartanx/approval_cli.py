"""The commands ``cloudspartanx approval ...``, ``upload`` and ``drift`` (Phase 12)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from cloudspartanx.api_client import ApiClient, ApiClientError
from cloudspartanx.code_bundle import CodeFolder, read_code


def _sides(args: argparse.Namespace) -> tuple[CodeFolder, CodeFolder]:
    old, new = read_code(Path(args.old)), read_code(Path(args.new))
    if old.other_hash and new.other_hash and old.other_hash != new.other_hash:
        raise ValueError("files that the code reads changed too, and a server check cannot see it")
    return old, new


def _hashes(old: CodeFolder, new: CodeFolder) -> dict[str, str]:
    return {
        "before_hash": old.code_hash,
        "after_hash": new.code_hash,
        "other_hash": new.other_hash,
    }


def _line(fix: dict[str, Any]) -> str:
    state = "trusted" if fix["trusted"] else fix["state"]
    return f"{fix['id']}  {state:9} {fix['resource']}  version {fix['version_hash'][:12]}"


def _approval(args: argparse.Namespace) -> int:
    client = ApiClient(args.project)
    cmd = args.approval_command
    if cmd == "request":
        old, new = _sides(args)
        job = client.server_check(old, new)
        outcome = str((job.get("result") or {}).get("outcome", ""))
        print(f"Server check: {outcome}")
        if outcome != "PASS":
            print("Only a Pass can be approved. Nothing was registered.")
            return 2
        fix = client.call(
            "POST",
            "/fixes",
            {
                **_hashes(old, new),
                "job_id": job["id"],
                "resource": args.resource,
                "change_kind": args.kind,
                "pr_url": args.pr or "",
                "finding_id": args.finding,
            },
        )
        print(f"Waiting for approval: {_line(fix)}")
        return 0
    if cmd == "list":
        for fix in client.call("GET", "/fixes")["items"]:
            print(_line(fix))
        return 0
    fix = client.call("GET", f"/fixes/{args.id}")
    if cmd == "show":
        print(json.dumps(fix, indent=2))
        return 0
    if cmd in ("approve", "reject"):
        # The person names the version they looked at, so nobody approves something newer.
        if len(args.version) < 12 or not fix["version_hash"].startswith(args.version):
            print("This is not the current version. Look at it again with 'approval show'.")
            return 2
        decision = "approved" if cmd == "approve" else "rejected"
        body = {
            "version_hash": fix["version_hash"],
            "decision": decision,
            "reason": args.reason,
        }
        done = client.call("POST", f"/fixes/{args.id}/decision", body)
        until = f", counts until {done['expires_at']}" if done["expires_at"] else ""
        print(f"{done['state']}{until}" + (f" ({done['note']})" if done["note"] else ""))
        return 0
    print(_line(client.call("POST", f"/fixes/{args.id}/merged")))
    return 0


def _verify(args: argparse.Namespace) -> int:
    """Yes only if everything is right now. Every doubt and every error is a no."""
    from cloudspartanx.checker import PASS, check_folders

    try:
        old, new = _sides(args)
        answer = ApiClient(args.project).call("POST", f"/fixes/{args.id}/verify", _hashes(old, new))
        if answer.get("ok") is not True:
            print(f"No: {answer.get('reason') or 'the server did not say yes'}")
            return 1
        report = check_folders(Path(args.old), Path(args.new))
        if report.outcome != PASS:
            print(f"No: a fresh check says {report.outcome}")
            return 1
        if _hashes(*_sides(args)) != _hashes(old, new):
            print("No: the files changed during the check")
            return 1
    except Exception as exc:
        print(f"No: {exc}")
        return 1
    print("Yes: this exact code is approved, and a fresh check passes")
    return 0


def _upload_parts(path: Path) -> list[tuple[str, dict[str, Any] | None]]:
    """One snapshot for each part of a scan set. None for a part that cannot be sent."""
    from cloudspartanx.scan_set import load_scan_set

    index, snapshots = load_scan_set(path)
    read = {(s["account_hash"], s["region"]): s for s in snapshots}
    parts: list[tuple[str, dict[str, Any] | None]] = []
    for entry in index.get("entries") or []:
        account, region = str(entry.get("account_hash") or ""), str(entry.get("region") or "")
        label = f"account ...{entry.get('account_last4')}, {region}"
        body = read.get((account, region))
        if body is None and entry.get("state") == "failed" and account and region != "all":
            # A part that could not be read is sent as such, or the server would keep
            # showing the older scan of this part as the newest.
            body = {
                "schema": "cloudspartanx-snapshot-1",
                "captured_at": index["captured_at"],
                "account_hash": account,
                "account_last4": entry.get("account_last4"),
                "region": region,
                "coverage": {"scan:region": "failed"},
                "resources": [],
                "not_checked": [f"{label}: the scan of this part failed"],
                "findings": [],
            }
        parts.append((label, body))
    return parts


def _print_open_problems(client: ApiClient) -> None:
    """The open problems with their IDs, for ``approval request --finding``."""
    try:
        answer = client.call("GET", "/findings?limit=100")
        for found in answer["items"]:
            if found["state"] in ("open", "reopened", "acknowledged", "in_repair"):
                name = str(found["resource_key"]).split(":", 3)[-1]
                name = "".join(c if c.isprintable() else "?" for c in name)  # data from a cloud
                print(f"Open problem {found['id']}  {found['severity']}  {found['rule']}  {name}")
        if answer.get("next_cursor"):
            print("There are more problems. See all of them in the website.")
    except (ApiClientError, KeyError, TypeError) as exc:
        print(f"The upload worked, but the open problems could not be listed: {exc}")
        print("See them in the website, on the page Findings.")


def _upload(args: argparse.Namespace) -> int:
    from cloudspartanx.snapshot import load_snapshot

    if args.scan_set:
        client = ApiClient(args.project)
        unsent = 0
        for label, body in _upload_parts(Path(args.scan_set)):
            if body is None:
                unsent += 1
                print(f"Not sent: {label} (it has no snapshot)")
                continue
            saved = client.call("POST", "/snapshots", body)
            print(f"Uploaded: {label}: {saved['resource_count']} resources, state {saved['state']}")
        _print_open_problems(client)
        return 2 if unsent else 0
    client = ApiClient(args.project)
    saved = client.call("POST", "/snapshots", load_snapshot(Path(args.snapshot)))
    print(f"Uploaded: {saved['resource_count']} resources, state {saved['state']}")
    _print_open_problems(client)
    return 0


def _drift(args: argparse.Namespace) -> int:
    from cloudspartanx.drift_state import add_drift_to_snapshot, find_drift, format_drift
    from cloudspartanx.snapshot import load_snapshot, write_snapshot

    snapshot = load_snapshot(Path(args.snapshot))
    report = find_drift(snapshot, Path(args.state))
    print(format_drift(report))
    if args.save:
        write_snapshot(
            add_drift_to_snapshot(snapshot, report, unmanaged=args.unmanaged), Path(args.save)
        )
        print(f"Saved with the drift as findings: {args.save}")
    if report.drifted:
        return 1
    return 2 if report.with_status("unknown") or not report.items else 0


def _guarded(command: Any) -> Any:
    def run(args: argparse.Namespace) -> int:
        try:
            return int(command(args))
        except (ApiClientError, ValueError, OSError, KeyError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 3
        except Exception as exc:
            print(f"Error: {type(exc).__name__}", file=sys.stderr)
            return 3

    return run


def add_commands(sub: Any) -> None:
    p_appr = sub.add_parser("approval", help="Ask for, give and check approvals (needs the API)")
    cmds = p_appr.add_subparsers(dest="approval_command", required=True)
    texts = {
        "request": "Let the server check a change and ask for its approval",
        "list": "List the changes of a project",
        "show": "Show one change",
        "approve": "Approve the version you looked at",
        "reject": "Reject the version you looked at",
        "verify": "Say yes only if exactly this code is approved and passes now",
        "merged": "Say that a change is merged and applied",
    }
    for name, text in texts.items():
        p = cmds.add_parser(name, help=text)
        p.add_argument("--project", required=True, help="Project ID")
        if name in ("request", "verify"):
            p.add_argument("--old", required=True, help="Folder with the code before")
            p.add_argument("--new", required=True, help="Folder with the code after")
        if name == "request":
            p.add_argument("--resource", required=True, help="For example aws_instance.web")
            p.add_argument("--kind", default="change", help="Kind of change, for example count")
            p.add_argument("--pr", help="Link to the pull request")
            p.add_argument("--finding", help="ID of the finding that this fixes")
        elif name != "list":
            p.add_argument("--id", required=True, help="ID of the change")
        if name in ("approve", "reject"):
            p.add_argument("--version", required=True, help="At least 12 letters of the version")
            p.add_argument("--reason", required=True)
        p.set_defaults(func=_verify if name == "verify" else _guarded(_approval))

    p_up = sub.add_parser("upload", help="Upload a snapshot file or a scan set to the API")
    p_up.add_argument("--project", required=True, help="Project ID")
    source = p_up.add_mutually_exclusive_group(required=True)
    source.add_argument("--snapshot", help="Snapshot JSON file")
    source.add_argument("--scan-set", help="Scan set folder or scan-set.json")
    p_up.set_defaults(func=_guarded(_upload))

    p_drift = sub.add_parser("drift", help="Compare the Terraform state with a snapshot")
    p_drift.add_argument("--snapshot", required=True, help="Snapshot JSON file")
    p_drift.add_argument("--state", required=True, help="Terraform state file")
    p_drift.add_argument("--save", help="Write the snapshot with the drift as findings")
    p_drift.add_argument(
        "--unmanaged", action="store_true", help="Also save what is not in Terraform"
    )
    p_drift.set_defaults(func=_guarded(_drift))
