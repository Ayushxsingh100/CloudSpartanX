"""Command-line entry point for CloudSpartanX.

``moto`` is imported lazily only in commands that use the simulated AWS (``scan``,
``fix``, ``verify``, ``demo``) so ``cloudspartanx check`` works without ``moto``.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from cloudspartanx import azure_cli, clock, gcp_cli, guardian_cli, money_cli
from cloudspartanx.checker import check_folders, write_report_json
from cloudspartanx.history import DEFAULT_HISTORY_PATH, append_event


def _cmd_check(args: argparse.Namespace) -> int:
    try:
        old_dir = Path(args.old)
        new_dir = Path(args.new)
        if args.download_modules:
            from cloudspartanx.modules_dl import download_modules

            old_dir = download_modules(old_dir)
            new_dir = download_modules(new_dir)
        report = check_folders(old_dir, new_dir)
        if args.json:
            write_report_json(report, Path(args.json))
        print(report.format_plain())
        return report.exit_code
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def _cmd_plan_fix(args: argparse.Namespace) -> int:
    try:
        from cloudspartanx.safe_directions import plan_or_fix_attribute

        tf_text = Path(args.file).read_text(encoding="utf-8") if args.file else ""
        out = plan_or_fix_attribute(
            args.resource_type,
            args.attribute,
            tf_text,
            source_is_dynamic=bool(args.dynamic),
            name=args.name or "",
        )
        print(json.dumps(out, indent=2))
        return 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def _every(text: str) -> float:
    """``15m`` as seconds."""
    units = {"s": 1, "m": 60, "h": 3600}
    number, unit = text[:-1], text[-1:].lower()
    if unit not in units or not number.isdigit() or not 60 <= int(number) * units[unit] <= 86400:
        raise ValueError("--every is from 1m to 24h, for example 15m or 1h")
    return float(int(number) * units[unit])


def _watch_scan(args: argparse.Namespace, *, with_rules: bool) -> Any:
    """A function that reads AWS once and writes a scan set into a folder."""
    import contextlib

    from cloudspartanx.aws_session import create_read_only_session
    from cloudspartanx.connections import REGION_RE, load_connections
    from cloudspartanx.scan_set import scan_account_regions, scan_connections, write_scan_set

    for region in args.region or []:
        if not REGION_RE.match(region):
            raise ValueError(f"{region[:40]!r} is not a region name")

    def scan(folder: Path) -> Path:
        if args.fake:
            from moto import mock_aws

            simulated: Any = mock_aws()
        else:
            simulated = contextlib.nullcontext()
        with simulated:
            if args.connections:
                index = scan_connections(
                    load_connections(Path(args.connections)),
                    out_dir=folder,
                    regions=list(args.region or []),
                    allow_real_aws=not args.fake,
                )
            else:

                def session(region: str) -> Any:
                    profile = None if args.fake else args.profile
                    return create_read_only_session(profile=profile, region=region)

                regions = list(args.region or ["us-east-1"])
                who = session(regions[0]).client("sts").get_caller_identity()
                index, _ = scan_account_regions(
                    session_factory=session,
                    account_id=str(who.get("Account", "")),
                    regions=regions,
                    out_dir=folder,
                    allow_real_aws=not args.fake,
                    # Always: the money guard counts load balancers and NAT gateways too.
                    include_extended=True,
                    # Without a rules file the findings are the problems; keep them as before.
                    extended_checks=with_rules,
                )
        return write_scan_set(index, folder)

    return scan


def _watch_rounds(args: argparse.Namespace) -> int:
    from datetime import timedelta

    from cloudspartanx.notifier import default_channels_from_env
    from cloudspartanx.watch_round import run_round
    from cloudspartanx.watcher import WatchLock

    if sum((bool(args.fake), bool(args.aws), bool(args.azure), bool(args.gcp))) != 1:
        raise ValueError("give exactly one of --fake, --aws, --azure or --gcp")
    if (args.azure or args.gcp) and (args.rules or args.connections or args.region):
        raise ValueError("--rules, --connections and --region are for AWS only")
    if args.gcp and args.subscription:
        raise ValueError("--subscription is for --azure, not for --gcp")
    if args.gcp_project and not args.gcp:
        raise ValueError("--gcp-project needs --gcp")
    every = _every(args.every)
    data_dir = Path(args.data)
    if args.azure:
        scan = azure_cli.watch_scan(args.subscription or [])
    elif args.gcp:
        scan = gcp_cli.watch_scan(args.gcp_project or [])
    else:
        scan = _watch_scan(args, with_rules=bool(args.rules))
    wished = _scan_wish(args.project) if args.project else None
    with WatchLock(data_dir):
        while True:
            started = clock.utc_now()
            seen = wished() if wished else None  # a later wish differs from this one
            code = 2
            try:
                done = run_round(
                    scan=scan,
                    rules_path=Path(args.rules) if args.rules else None,
                    data_dir=data_dir,
                    channels=default_channels_from_env(),
                    include_names=bool(args.include_names),
                    warn_at=args.warn_at,
                    pause=timedelta(seconds=every),
                    settings_path=Path(args.settings) if args.settings else None,
                    where=(
                        "Azure"
                        if args.azure
                        else (
                            "Google Cloud"
                            if args.gcp
                            else (
                                "all connections"
                                if args.connections
                                else ", ".join(args.region or ["us-east-1"])
                            )
                        )
                    ),
                )
            except (ValueError, OSError) as exc:
                if args.once:
                    raise
                # A round that did not work is not the end: the next one tries again.
                print(f"Watch round failed: {_safe_reason(exc)}", file=sys.stderr)
            else:
                for message in done.shown:
                    print(f"Message: {message.subject} | {message.body}")
                for note in done.notes:
                    print(f"Note: {note}")
                if done.problem:
                    print(f"Watch round failed: {done.problem}", file=sys.stderr)
                print(
                    f"Watch round complete: {done.observations} observation(s), "
                    f"{done.queued} queued, {done.sent} sent, {done.failed} failed."
                )
                code = 0 if done.seen and not done.failed else 2
            if args.once:
                return code
            # A late round starts at once, and only once.
            wait = every - (clock.utc_now() - started).total_seconds()
            if wait > 0:
                _wait_for_round(wait, seen, wished)


WISH_EVERY_SECONDS = 20.0


def _scan_wish(project: str) -> Any:
    """A function that asks the API when a scan was last wished for. None: not known."""
    from datetime import datetime

    from cloudspartanx.api_client import ApiClient, ApiClientError

    client = ApiClient(project)

    def wanted() -> Any:
        try:
            at = client.call("GET", "/scan-wishes").get("wanted_at")
            return datetime.fromisoformat(at) if at else None
        except (ApiClientError, ValueError, TypeError) as exc:
            print(f"Cannot ask for scan wishes: {_safe_reason(exc)}", file=sys.stderr)
            print("Next: check CSX_API_URL and CSX_API_TOKEN. The watch goes on.", file=sys.stderr)
            return None

    return wanted


def _wait_for_round(seconds: float, seen: Any, wished: Any) -> None:
    """Wait for the next round. A wish that is newer than the last scan ends the wait.

    Only the server's own times are compared, so the clock of this computer does not matter.
    """
    if wished is None:
        clock.pause(seconds)
        return
    left = seconds
    while left > 0:
        at = wished()
        if at is not None and at != seen:
            print("A new scan was wished for. Scanning now.")
            return
        step = min(left, WISH_EVERY_SECONDS)
        clock.pause(step)
        left -= step


def _cmd_watch(args: argparse.Namespace) -> int:
    try:
        from datetime import datetime

        from cloudspartanx.notifier import AlertMessage, default_channels_from_env
        from cloudspartanx.watcher import WatchStore

        now = clock.utc_now()
        subcmd = getattr(args, "watch_command", None)
        if subcmd == "test-message":
            channels = default_channels_from_env()
            if not channels:
                print("No notification channels configured in environment.")
                return 0
            msg = AlertMessage(
                message_id=f"test-{int(now.timestamp())}",
                subject="CloudSpartanX test message",
                body=args.text,
                channel_payload={"event": "test", "timestamp": now.isoformat()},
            )
            failed = 0
            for ch in channels:
                try:
                    ch.send(msg)
                    print(f"{ch.name}: sent")
                except Exception as exc:
                    failed += 1
                    print(f"{ch.name}: {exc}")
            print(f"Sent test message via {len(channels) - failed} channel(s).")
            return 2 if failed else 0

        if not args.data:
            raise ValueError("--data is required")
        data_dir = Path(args.data)

        if subcmd == "status":
            store = WatchStore(data_dir)
            try:
                rows = store.open_states("*")
            finally:
                store.close()
            for row in rows:
                print(f"{row['state']}: {row['rule_id']} {row['resource_key']}")
            print(f"{len(rows)} open problem(s).")
            return 0

        if subcmd == "snooze":
            until = datetime.fromisoformat(args.until.replace("Z", "+00:00"))
            if until.tzinfo is None:
                raise ValueError("give a time zone, for example 2026-12-31T18:00:00+05:30")
            store = WatchStore(data_dir)
            try:
                keys = [
                    row["resource_key"]
                    for row in store.open_states("*")
                    if row["rule_id"] == args.rule
                    and (
                        row["resource_key"] == args.resource
                        or row["resource_key"].endswith(f":{args.resource}")
                    )
                ]
                if not keys and not args.resource.startswith(("aws:", "azure:", "gcp:")):
                    raise ValueError(
                        "this rule has no open problem on this resource. See: watch status"
                    )
                for key in keys or [args.resource]:
                    store.set_snooze(
                        rule_id=args.rule,
                        resource_key=key,
                        until=until,
                        reason=args.reason,
                        now=now,
                    )
            finally:
                store.close()
            print(f"Snoozed {args.rule} on {args.resource} until {until.isoformat()}.")
            return 0

        return _watch_rounds(args)
    except KeyboardInterrupt:
        print("Watcher stopped cleanly.")
        return 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def _cmd_connect(args: argparse.Namespace) -> int:
    try:
        import contextlib

        from cloudspartanx.connections import (
            check_connection,
            generate_external_id,
            load_connections,
            render_role_cloudformation,
        )

        subcmd = args.connect_cmd
        if subcmd == "new-id":
            print(generate_external_id())
            return 0
        if subcmd == "template":
            text = render_role_cloudformation(args.trusted_account)
            if args.out:
                out_path = Path(args.out)
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(text, encoding="utf-8")
                print(f"Wrote CloudFormation template to {out_path}")
            else:
                print(text, end="")
            return 0
        if subcmd == "check":
            conns = load_connections(Path(args.file))
            if args.fake:
                from moto import mock_aws

                simulated: Any = mock_aws()
            else:
                simulated = contextlib.nullcontext()
            with simulated:
                from cloudspartanx import cloud_sets

                results = [
                    (
                        check_connection(c, region=args.region, allow_real_aws=not bool(args.fake))
                        if c.cloud == "aws"
                        else cloud_sets.check(c, fake=bool(args.fake))
                    )
                    for c in conns
                ]
            if args.json:
                print(json.dumps(results, indent=2, sort_keys=True))
            else:
                for r in results:
                    acct = f"...{r['account_last4']}" if r["account_last4"] else "unknown"
                    note = f", but {r['note']}" if r["note"] else ""
                    print(f"{r['name']}: {r['state']}{note} (account {acct})")
                    if r["refused"]:
                        print(f"  refused: {', '.join(r['refused'])}")
                    if r["not_tested"]:
                        print(f"  not tested: {', '.join(r['not_tested'])}")
                    if r["error"]:
                        print(f"  error: {r['error']}")
            return 0 if all(r["state"] in ("ready", "off") for r in results) else 2
        raise ValueError(f"unknown connect subcommand: {subcmd}")
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def _tag_names(args: argparse.Namespace) -> tuple[str, ...]:
    from cloudspartanx.snapshot import SNAPSHOT_TAGS

    if args.tags is None:
        return SNAPSHOT_TAGS
    names = tuple(sorted({t.strip() for t in args.tags.split(",") if t.strip()}))
    if len(names) > 50 or any(len(t) > 128 for t in names):
        raise ValueError("--tags takes up to 50 tag names of up to 128 letters")
    return names


def _safe_reason(exc: Exception) -> str:
    """Our own messages as they are, everything else only as its kind."""
    from cloudspartanx.aws_session import error_code
    from cloudspartanx.connections import ConnectionError as ConnectionsError
    from cloudspartanx.identity import mask_account_numbers

    if isinstance(exc, ConnectionsError | OSError):
        return mask_account_numbers(str(exc))
    return error_code(exc)


def _scan_connections(args: argparse.Namespace) -> int:
    """``scan --connections``: every connection of the file, in one scan set."""
    try:
        import contextlib

        from cloudspartanx.connections import load_connections
        from cloudspartanx.scan_set import (
            format_scan_set,
            scan_connections,
            scan_exit_code,
            write_scan_set,
        )

        conns = load_connections(Path(args.connections))
        out_dir = Path(args.out) if args.out else Path(".cloudspartanx") / "scan-set"
        if args.fake:
            from moto import mock_aws

            simulated: Any = mock_aws()
        else:
            simulated = contextlib.nullcontext()
        with simulated:
            index = scan_connections(
                conns,
                out_dir=out_dir,
                regions=list(args.region or []),
                all_regions=bool(args.all_regions),
                allow_real_aws=not args.fake,
                tag_names=_tag_names(args),
            )
        path = write_scan_set(index, out_dir)
        print(format_scan_set(index, path))
        return scan_exit_code(index)
    except Exception as exc:
        print(f"Error: {_safe_reason(exc)}", file=sys.stderr)
        return 3


def _cmd_scan(args: argparse.Namespace) -> int:
    if sum((bool(args.fake), bool(args.aws), bool(args.azure), bool(args.gcp))) != 1:
        print("Error: give exactly one of --fake, --aws, --azure or --gcp", file=sys.stderr)
        return 3
    if args.azure:
        return azure_cli.run_scan(args)
    if args.gcp:
        return gcp_cli.run_scan(args)
    if args.project:
        print("Error: --project needs --gcp", file=sys.stderr)
        return 3
    if args.subscription or args.disks_need_own_key:
        print("Error: --subscription and --disks-need-own-key need --azure", file=sys.stderr)
        return 3
    if args.connections:
        if args.data:
            print("Error: with --connections use findings --data --scan-set", file=sys.stderr)
            return 3
        return _scan_connections(args)
    from cloudspartanx.connections import REGION_RE

    for region in args.region or []:
        if not REGION_RE.match(region):
            print(f"Error: {region[:40]!r} is not a region name", file=sys.stderr)
            return 3
    if args.all_regions or args.out or (args.region and len(args.region) > 1):
        try:
            from cloudspartanx.aws_session import create_read_only_session
            from cloudspartanx.scan_set import (
                discover_regions,
                format_scan_set,
                scan_account_regions,
                scan_exit_code,
                write_scan_set,
            )

            out_dir = Path(args.out) if args.out else Path(".cloudspartanx") / "scan-set"
            requested = list(args.region or [])
            if args.fake:
                from moto import mock_aws

                def _fake_factory(reg: str) -> Any:
                    return create_read_only_session(region=reg)

                with mock_aws():
                    probe = _fake_factory(requested[0] if requested else "us-east-1")
                    if args.all_regions:
                        enabled, off, err = discover_regions(probe)
                        if err:
                            print(f"Error: list of regions is unknown: {err}", file=sys.stderr)
                            return 2
                        regions = enabled
                    else:
                        regions = requested or ["us-east-1"]
                        off = []
                    acct_id = str(probe.client("sts").get_caller_identity().get("Account", ""))
                    index, _ = scan_account_regions(
                        session_factory=_fake_factory,
                        account_id=acct_id,
                        regions=regions,
                        off_regions=off,
                        out_dir=out_dir,
                        allow_real_aws=False,
                        include_extended=True,
                        tag_names=_tag_names(args),
                    )
            else:

                def _aws_factory(reg: str) -> Any:
                    return create_read_only_session(profile=args.profile, region=reg)

                probe = _aws_factory(requested[0] if requested else "us-east-1")
                if args.all_regions:
                    enabled, off, err = discover_regions(probe)
                    if err:
                        print(f"Error: list of regions is unknown: {err}", file=sys.stderr)
                        return 2
                    regions = enabled
                else:
                    regions = requested or [probe.region_name or "us-east-1"]
                    off = []
                acct_id = str(probe.client("sts").get_caller_identity().get("Account", ""))
                index, _ = scan_account_regions(
                    session_factory=_aws_factory,
                    account_id=acct_id,
                    regions=regions,
                    off_regions=off,
                    out_dir=out_dir,
                    allow_real_aws=True,
                    include_extended=True,
                    tag_names=_tag_names(args),
                )
            idx_path = write_scan_set(index, out_dir)
            if args.data:
                from cloudspartanx.finding_states import Store
                from cloudspartanx.scan_set import load_scan_set

                store = Store(Path(args.data))
                for snap in load_scan_set(idx_path)[1]:
                    store.apply_scan(snap)
                store.save()
            print(format_scan_set(index, idx_path))
            return scan_exit_code(index)
        except Exception as exc:
            print(f"Error: {_safe_reason(exc)}", file=sys.stderr)
            return 3
    single_region = args.region[0] if args.region else None
    try:
        import os
        import tempfile

        from cloudspartanx.aws_session import mask_accounts
        from cloudspartanx.scan import format_scan_plain, match_findings, scan_aws
        from cloudspartanx.scan_action import (
            build_findings_file,
            detect_repo_private,
            download_s3_state,
            format_scan_summary,
            guard_finding_item,
            parse_s3_uri,
            write_findings_file,
        )
        from cloudspartanx.state_map import load_state_map

        if not args.code:
            raise ValueError("--code is required")
        code_dir = Path(args.code)
        gh_token = os.environ.get("GH_TOKEN", "") or os.environ.get("GITHUB_TOKEN", "")
        gh_repo = os.environ.get("GITHUB_REPOSITORY", "")
        if gh_token and gh_repo:
            is_private = detect_repo_private(gh_repo, gh_token)
        else:
            is_private = os.environ.get("CSX_REPO_PRIVATE", "").lower() == "true"

        extended = bool(args.snapshot_out or args.guard_rules or args.data)
        guard_rules: list[dict[str, Any]] = []
        if args.guard_rules:
            from cloudspartanx.guard_rules import load_rules_file

            guard_rules = load_rules_file(Path(args.guard_rules))

        if args.fake:
            from moto import mock_aws

            from cloudspartanx.fake_aws import simulated_deploy

            with mock_aws():
                deployed = simulated_deploy(code_dir, stable_ids=True)
                scan = scan_aws(deployed.session, include_extended=extended)
                state_path = Path(args.state) if args.state else deployed.state_path
                smap = load_state_map(state_path)
                matched, warnings = match_findings(scan, smap, code_dir)
            banner = "Simulated deploy completed (fake AWS via moto)."
            account_id_for_snap = "000000000000"
            region_for_snap = deployed.session.region_name or "us-east-1"
        else:
            if not args.state and not args.state_s3:
                raise ValueError("--state or --state-s3 is required with --aws")
            if args.state and args.state_s3:
                raise ValueError("give only one of --state or --state-s3")
            from cloudspartanx.aws_session import (
                account_last4_and_region,
                allow_state_object,
                create_read_only_session,
            )

            session = create_read_only_session(profile=args.profile, region=single_region)
            last4, region = account_last4_and_region(session)
            banner = f"Scanning AWS account ...{last4} (region: {region}, read-only)."
            scan = scan_aws(session, allow_real_aws=True, include_extended=extended)
            account_id_for_snap = session.client("sts").get_caller_identity().get("Account", "")
            region_for_snap = region
            if args.state_s3:
                allow_state_object(session, *parse_s3_uri(args.state_s3))
                with tempfile.TemporaryDirectory(prefix="csx-state-") as tmp_dir:
                    dest = Path(tmp_dir) / "terraform.tfstate"
                    with download_s3_state(session.client("s3"), args.state_s3, dest) as st:
                        smap = load_state_map(st)
            else:
                smap = load_state_map(Path(args.state))
            matched, warnings = match_findings(scan, smap, code_dir)

        if args.guard_rules and not args.snapshot_out and not args.data:
            # Guard rules need the wider reads. They do not switch on its other findings.
            wider = {f.finding_type for f in scan.extended_findings}
            matched = [m for m in matched if m.finding.finding_type not in wider]
        guard_lines: list[str] = []
        guard_items: list[dict[str, Any]] = []
        if extended:
            from datetime import UTC, datetime

            from cloudspartanx.identity import make_account_ref
            from cloudspartanx.snapshot import build_snapshot, observed_findings, write_snapshot

            acct_ref = make_account_ref(account_id_for_snap)
            snap = build_snapshot(
                scan.inventory,
                account_ref=acct_ref,
                region=region_for_snap,
                coverage=scan.coverage,
                not_checked=scan.not_checked,
                tag_names=_tag_names(args),
            )
            for number, rule in enumerate(guard_rules, start=1):
                from cloudspartanx.guard_rules import run_rule

                short, breaches, _ = run_rule(rule["policy"], snap, now=datetime.now(UTC))
                guard_lines.append(
                    f"  {number}. {rule['words']}: {short['status']} "
                    f"({short['breaches']} found, {short['not_checked']} not checked)"
                )
                if short["not_checked"] or short["snapshot_state"] != "fresh":
                    scan.not_checked.append(f"guard rule {number} could not be fully checked")
                guard_items += [
                    guard_finding_item(rule, str(res.get("ResourceKey") or "")) for res in breaches
                ]
            snap["findings"] = observed_findings(scan, account_ref=acct_ref, region=region_for_snap)
            if args.snapshot_out:
                write_snapshot(snap, Path(args.snapshot_out))
            if args.data:
                from cloudspartanx.finding_states import Store

                store = Store(Path(args.data))
                store.apply_scan(
                    snap,
                    {
                        (m.finding.finding_type, m.finding.rule_id): m.address
                        for m in matched
                        if m.address
                    },
                )
                store.save()

        fdoc = build_findings_file(matched, scan.not_checked, is_private=is_private)
        fdoc["findings"] += guard_items
        if args.findings_out:
            write_findings_file(fdoc, Path(args.findings_out))
        if args.json:
            Path(args.json).write_text(
                mask_accounts(
                    json.dumps(
                        {
                            "findings": [m.to_dict() for m in matched],
                            "warnings": warnings,
                            "not_checked": scan.not_checked,
                        },
                        indent=2,
                    )
                )
                + "\n",
                encoding="utf-8",
            )
        if args.findings_out and not is_private:
            print(format_scan_summary(fdoc, is_private=False))
        else:
            print(banner)
            if scan.not_checked:
                print("Not checked:")
                for item in scan.not_checked:
                    print(mask_accounts(f"  - {item}"))
            extra = [w for w in warnings if w not in scan.not_checked]
            print(mask_accounts(format_scan_plain(matched, extra, scan.not_checked)))
            if guard_lines:
                print("Guard rules (no automatic fix):")
                print(mask_accounts("\n".join(guard_lines)))
        return 2 if scan.not_checked else 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def _cmd_fix(args: argparse.Namespace) -> int:
    try:
        from cloudspartanx.fixer import PASS, run_fix_loop, save_fix_artifact
        from cloudspartanx.rag import RAG_DEFAULT

        if not args.code:
            raise ValueError("--code is required")
        code_dir = Path(args.code)
        mirror = Path(args.mirror) if args.mirror else None
        if args.findings:
            from cloudspartanx.scan_action import (
                load_and_validate_findings_file,
                select_ssh_findings,
            )

            fdoc = load_and_validate_findings_file(Path(args.findings))
            selected = select_ssh_findings(fdoc)
            if not selected:
                print("No open-SSH findings to fix.")
                return 0
            target_address = str(selected[0]["address"])
        elif args.address:
            target_address = args.address
        else:
            raise ValueError("either --address or --findings is required")
        is_s3 = any(
            tok in target_address
            for tok in ("aws_s3_bucket.", "aws_s3_bucket_public_access_block.")
        )
        if is_s3:
            from cloudspartanx.fixer import FixResult
            from cloudspartanx.s3_fix import S3_FIX_LABEL, fix_s3_public_access

            s3_res = fix_s3_public_access(code_dir, target_address)
            result = FixResult(
                outcome=s3_res.outcome,
                model="rule",
                model_notice=S3_FIX_LABEL,
                target_sg_address=s3_res.bucket_address,
                winning_dir=s3_res.fixed_dir,
                winning_report=s3_res.report,
                allowed_scope=(s3_res.bucket_address,),
            )
            artifact_dir = save_fix_artifact(result, code_dir, address=s3_res.bucket_address)
            print(f"S3 fix ({S3_FIX_LABEL}): {s3_res.outcome}")
            for reason in s3_res.reasons:
                print(f"  - {reason}")
            print(f"Fix artifact saved to: {artifact_dir}")
            return 0 if s3_res.outcome == PASS else 1
        result = run_fix_loop(
            code_dir,
            target_address,
            model_spec=args.model,
            mirror_dir=mirror,
            rag=RAG_DEFAULT if args.notes is None else args.notes,
        )
        for t in result.tries:
            append_event(
                "fix_attempt",
                {
                    "address": target_address,
                    "attempt": t.attempt,
                    "model": t.model,
                    "prompt_version": t.prompt_version,
                    "documents": list(t.documents),
                    "result": t.result,
                    "reason": t.reason,
                },
                path=DEFAULT_HISTORY_PATH,
            )
        artifact_dir = save_fix_artifact(result, code_dir, address=target_address)
        append_event(
            "fix_saved",
            {"fix_id": artifact_dir.name, "address": target_address, "outcome": result.outcome},
            path=DEFAULT_HISTORY_PATH,
        )
        print(result.format_plain())
        if args.explain:
            from cloudspartanx.explain import AI_LABEL, generate_explanation
            from cloudspartanx.export import build_export
            from cloudspartanx.fixer import make_provider

            exp_provider, _, exp_model, _ = make_provider(args.model)
            facts = build_export(
                fix_result=result,
                address=target_address,
                report=result.winning_report,
                diff_text="",
                second_scan=None,
                created_at="",
            )
            explained = generate_explanation(facts, exp_provider, model_name=exp_model)
            print(f"Facts summary: {explained.facts_text}")
            if explained.ai_explanation:
                print(f"Explanation ({AI_LABEL}):")
                for k in ("problem", "change", "proof"):
                    print(f"  {k}: {explained.ai_explanation[k]}")
        print(f"Fix artifact saved to: {artifact_dir}")
        return 0 if result.outcome == PASS else 1
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def _cmd_fix_findings(args: argparse.Namespace) -> int:
    try:
        from cloudspartanx.scan_action import run_fix_findings

        mirror = Path(args.mirror) if args.mirror else None
        out = run_fix_findings(
            Path(args.findings),
            Path(args.code),
            model_spec=args.model,
            mirror_dir=mirror,
            base_branch=args.base_branch,
            repo_root=Path(args.repo_root) if args.repo_root else Path.cwd(),
            open_github_pr=not args.dry_run,
            limit=args.limit,
            allowed_range=args.allowed_range,
            out_dir=Path(args.out) if args.out else None,
            data_dir=Path(args.data) if args.data else None,
        )
        import os

        is_private = os.environ.get("CSX_REPO_PRIVATE", "").lower() == "true"
        print(out.format_summary(is_private=is_private))
        return 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def _strip_code_subdir(path: Path, code_subdir: str) -> Path:
    """Return the folder above ``code_subdir``, for example ``infra`` for ``infra/envs/prod``."""
    parts = Path(code_subdir).parts
    if path.parts[-len(parts) :] != parts:
        raise ValueError(f"{path} must end with the fixed code folder {code_subdir}")
    return Path(*path.parts[: -len(parts)])


def _cmd_propose(args: argparse.Namespace) -> int:
    try:
        from cloudspartanx.fixer import PASS, FixResult, load_fix_artifact
        from cloudspartanx.propose import propose_fix

        old_dir = Path(args.old)
        if args.fix:
            fix_result, new_dir, found_addr, _ = load_fix_artifact(Path(args.fix))
            sg = args.sg or fix_result.target_sg_address
            summary = args.summary or f"Open SSH finding on {found_addr or sg}"
        else:
            if not args.new:
                raise ValueError("either --fix <path> or --new <folder> is required")
            new_dir = Path(args.new)
            sg = args.sg
            if not sg:
                raise ValueError("--sg is required when --fix is not provided")
            fix_result = FixResult(
                outcome=PASS,
                model=args.model,
                model_notice="scripted model, not a real AI" if args.model == "scripted" else "",
                target_sg_address=sg,
                allowed_scope=(sg,),
            )
            summary = args.summary or f"Open SSH finding on {sg}"

        out_dir = Path(args.output) if args.output else Path(".cloudspartanx") / "proposal"
        dl_mods = old_dir / ".terraform" / "modules"
        # --old and --target-subdir name the code folder; the fix may also hold modules above it.
        target_subdir = args.target_subdir
        if fix_result.code_subdir != ".":
            old_dir = _strip_code_subdir(old_dir.resolve(), fix_result.code_subdir)
            if target_subdir is not None:
                target_subdir = _strip_code_subdir(
                    Path(target_subdir), fix_result.code_subdir
                ).as_posix()
        ai_explanation = None
        if args.explain:
            from cloudspartanx.explain import generate_explanation
            from cloudspartanx.export import build_export
            from cloudspartanx.fixer import make_provider

            exp_provider, _, exp_model, _ = make_provider(args.model)
            old_check_dir = (
                old_dir / fix_result.code_subdir if fix_result.code_subdir != "." else old_dir
            )
            new_check_dir = (
                new_dir / fix_result.code_subdir if fix_result.code_subdir != "." else new_dir
            )
            real_report = check_folders(old_check_dir, new_check_dir)
            facts = build_export(
                fix_result=fix_result,
                address=sg,
                report=real_report,
                diff_text="",
                second_scan=None,
                created_at="",
                finding={"description": summary},
            )
            explained = generate_explanation(facts, exp_provider, model_name=exp_model)
            print(f"Facts summary: {explained.facts_text}")
            ai_explanation = explained.ai_explanation
        proposal = propose_fix(
            old_dir,
            new_dir,
            fix_result,
            problem_summary=summary,
            output_dir=out_dir,
            github=bool(args.github),
            repo_root=Path(args.repo_root) if args.repo_root else Path.cwd(),
            target_subdir=target_subdir,
            is_demo=not args.non_demo,
            dl_modules_dir=dl_mods if dl_mods.is_dir() else None,
            code_subdir=fix_result.code_subdir,
            ai_explanation=ai_explanation,
        )
        print(f"Proposal prepared: {proposal.title}")
        if proposal.pr_url:
            print(f"Pull request: {proposal.pr_url}")
        elif proposal.output_dir:
            print(f"Dry-run output written to: {proposal.output_dir}")
        return 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def _cmd_verify(args: argparse.Namespace) -> int:
    if bool(args.fake) == bool(args.aws):
        print("Error: give exactly one of --fake or --aws", file=sys.stderr)
        return 3
    try:
        from cloudspartanx.s3_fix import verify_s3_bucket_protected
        from cloudspartanx.verify import verify_fix

        if not args.code:
            raise ValueError("--code is required")
        code_dir = Path(args.code)
        is_s3 = args.sg.startswith("aws_s3_bucket.") or ".aws_s3_bucket." in args.sg
        if args.fake:
            from moto import mock_aws

            from cloudspartanx.fake_aws import simulated_deploy

            with mock_aws():
                deployed = simulated_deploy(code_dir)
                state_path = Path(args.state) if args.state else deployed.state_path
                if is_s3:
                    result = verify_s3_bucket_protected(deployed.session, state_path, args.sg)
                else:
                    result = verify_fix(deployed.session, state_path, args.sg)
        else:
            if not args.state:
                raise ValueError("--state is required with --aws")
            from cloudspartanx.aws_session import (
                account_last4_and_region,
                create_read_only_session,
            )

            session = create_read_only_session(profile=args.profile, region=args.region)
            last4, region = account_last4_and_region(session)
            print(f"Verifying AWS account ...{last4} (region: {region}, read-only).")
            if is_s3:
                result = verify_s3_bucket_protected(
                    session, Path(args.state), args.sg, allow_real_aws=True
                )
            else:
                result = verify_fix(session, Path(args.state), args.sg, allow_real_aws=True)
        append_event(
            "second_scan",
            {
                "trusted": result.trusted,
                "target_sg_address": result.target_sg_address,
                "group_id": result.group_id,
                "reasons": result.reasons,
            },
            path=DEFAULT_HISTORY_PATH,
        )
        print(result.format_plain())
        return 0 if result.trusted else 1
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def _cmd_modules(args: argparse.Namespace) -> int:
    try:
        from cloudspartanx.modules_dl import download_modules

        out = download_modules(Path(args.code))
        print(f"Modules downloaded in isolated copy: {out}")
        return 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def _cmd_demo(args: argparse.Namespace) -> int:
    try:
        from cloudspartanx.demo import run_demo

        mirror = Path(args.mirror) if args.mirror else None
        hist = Path(args.history) if args.history else DEFAULT_HISTORY_PATH
        result = run_demo(
            modules=bool(args.modules),
            mirror_dir=mirror,
            history_path=hist,
            export_path=Path(args.export) if args.export else None,
        )
        for line in result.output_lines:
            print(line)
        return 0 if result.verify_result.trusted else 1
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def _cmd_export(args: argparse.Namespace) -> int:
    try:
        from cloudspartanx.export import add_second_scan, read_events, write_export

        fix_dir = Path(args.fix)
        run = json.loads((fix_dir / "run.json").read_text(encoding="utf-8"))
        add_second_scan(run, fix_dir.resolve().name, read_events(DEFAULT_HISTORY_PATH))
        out = write_export(run, Path(args.out))
        print(f"Run exported to: {out} (status: {run['status']})")
        return 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def _cmd_eval_compare(args: argparse.Namespace) -> int:
    from cloudspartanx.eval_compare import compare_results

    try:
        if args.what[0] != "compare" or len(args.what) != 3:
            raise ValueError("use: eval compare A.json B.json")
        print(compare_results(Path(args.what[1]), Path(args.what[2])))
        return 0
    except (OSError, ValueError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        hint = "Next: give two result files that `cloudspartanx eval --model` wrote"
        print(hint, file=sys.stderr)
        return 3


def _cmd_ai(args: argparse.Namespace) -> int:
    from cloudspartanx.ai_tasks import TASKS
    from cloudspartanx.find_notes import find, measure

    if args.ai_command == "tasks":
        rows = [task.to_dict() for task in TASKS.values()]
        if args.json:
            print(json.dumps(rows, indent=2))
            return 0
        for task in TASKS.values():
            print(f"{task.task_id}  {task.name}  (version {task.version})")
            print(f"  may see: {', '.join(task.facts)}")
            print(f"  answer: {task.answer}")
            print(f"  limits: {task.max_output_tokens} tokens of answer per request")
        return 0
    try:
        if args.measure:
            questions = json.loads(Path(args.measure).read_text(encoding="utf-8"))
            print(json.dumps(measure(questions), indent=2))
            return 0
        if not args.query:
            raise ValueError("give a question, or --measure FILE")
        for doc in find(args.query):
            print(f"{doc.note_id}  [{doc.date}]  {doc.title}\n  {doc.source}")
        return 0
    except (OSError, ValueError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        print("Next: give a question in quotes, or --measure evals/search.json", file=sys.stderr)
        return 3


def _cmd_eval_all(args: argparse.Namespace) -> int:
    from cloudspartanx.eval_all import run_all
    from cloudspartanx.eval_report import report

    try:
        kind, _, model = (args.model or "").partition(":")
        if kind != "ollama" or not model:
            raise ValueError("eval all runs a model on this computer: --model ollama:<model>")
        safe_name = "".join(c if c.isalnum() or c in ".-" else "-" for c in args.model)
        root = Path(args.repo_root)
        out = Path(args.out) if args.out else root / "evals" / "results" / f"all-{safe_name}.json"
        doc = run_all(
            out,
            repo_root=root,
            model=model,
            mirror=Path(args.mirror) if args.mirror else None,
            hidden=args.open_hidden,
        )
        page = out.with_suffix(".md")
        page.write_text(report(doc, root), encoding="utf-8", newline="\n")
        print(f"Results: {out}\nReport: {page}")
        if not doc["complete"]:
            print("Not complete: run the same command again later to continue.")
        return 0 if doc["complete"] else 2
    except KeyboardInterrupt:
        print("Stopped. Every answer so far is saved. Run the same command again to go on.")
        return 2
    except (OSError, ValueError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def _cmd_eval_marks(args: argparse.Namespace) -> int:
    from cloudspartanx.eval_all import load_result
    from cloudspartanx.eval_marks import check_marks, marks_as_text, without_mark

    try:
        if len(args.what) != 2:
            raise ValueError("use: eval marks RESULT.json")
        root = Path(args.repo_root)
        marks_file = Path(args.marks) if args.marks else None
        marks = check_marks(
            load_result(Path(args.what[1])),
            root,
            marks_file=marks_file,
            current=load_result(Path(args.current)) if args.current else None,
        )
        print(marks_as_text(marks, without_mark(root, marks_file)))
        return 0
    except (OSError, ValueError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def _cmd_eval_report(args: argparse.Namespace) -> int:
    from cloudspartanx.eval_all import load_result
    from cloudspartanx.eval_report import report

    try:
        if len(args.what) != 2:
            raise ValueError("use: eval report RESULT.json")
        current = load_result(Path(args.current)) if args.current else None
        text = report(load_result(Path(args.what[1])), Path(args.repo_root), current=current)
        if args.out:
            Path(args.out).write_text(text, encoding="utf-8", newline="\n")
        print(text, end="")
        return 0
    except (OSError, ValueError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def _cmd_eval_sheet(args: argparse.Namespace) -> int:
    from cloudspartanx.eval_all import load_result
    from cloudspartanx.eval_report import count_sheet, sheet

    try:
        if len(args.what) != 2:
            raise ValueError("use: eval sheet RESULT.json --out SHEET.md, or eval count SHEET.md")
        if args.what[0] == "count":
            print(count_sheet(Path(args.what[1]).read_text(encoding="utf-8-sig")))
            return 0
        out = Path(args.out or "explanations-to-read.md")
        text = sheet(load_result(Path(args.what[1])))
        if out.exists():
            raise ValueError(
                f"{out} is already there. It may hold your answers: give another --out"
            )
        out.write_text(text, encoding="utf-8", newline="\n")
        print(f"Sheet written: {out}")
        return 0
    except (OSError, ValueError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def _cmd_eval_training(args: argparse.Namespace) -> int:
    from cloudspartanx.eval_training import check_training

    try:
        folder = Path(args.data) if args.data else None
        sentences, questions, found = check_training(Path(args.repo_root), folder)
    except (OSError, ValueError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3
    print(f"Compared {sentences} training sentences against {questions} questions.")
    if not found:
        print("No test or hidden question in the training data, also none that is nearly equal.")
        return 0
    print(f"{len(found)} training sentences are the same or nearly the same as a question:")
    for line in found[:50]:
        print(f"  {line}")
    return 1


def _cmd_eval(args: argparse.Namespace) -> int:
    if args.what == ["training"]:
        return _cmd_eval_training(args)
    if args.what[:1] in (["sheet"], ["count"]):
        return _cmd_eval_sheet(args)
    if args.what[:1] == ["report"]:
        return _cmd_eval_report(args)
    if args.what == ["all"]:
        return _cmd_eval_all(args)
    if args.what[:1] == ["marks"]:
        return _cmd_eval_marks(args)
    if args.what:
        return _cmd_eval_compare(args)
    if not args.model:
        print("Error: eval needs --model ollama:<model> or gemini:<model>", file=sys.stderr)
        print("Next: add --model, for example --model ollama:llama3", file=sys.stderr)
        return 2
    try:
        from cloudspartanx.evaluate import load_cases, run_eval
        from cloudspartanx.fixer import default_terraform_validate, make_provider
        from cloudspartanx.guide import GUIDE_VERSION

        if args.model == "scripted":
            raise ValueError("the AI tests need a real model: ollama:<model> or gemini:<model>")
        cases_file = Path(args.cases)
        cases = load_cases(cases_file)
        if args.only:
            wanted = args.only.split(",")
            if unknown := sorted(set(wanted) - {c["id"] for c in cases}):
                raise ValueError(f"unknown case: {', '.join(unknown)}")
            cases = [c for c in cases if c["id"] in wanted]
        safe_name = "".join(c if c.isalnum() or c in ".-" else "-" for c in args.model)
        out = (
            Path(args.out)
            if args.out
            else Path("evals") / "results" / f"{safe_name}-{GUIDE_VERSION}.json"
        )
        pause = args.pause
        if pause is None:
            pause = 7.0 if args.model.startswith("gemini:") else 0.0
        doc = run_eval(
            cases,
            out,
            repo_root=Path(args.repo_root),
            model_spec=args.model,
            make=lambda: make_provider(args.model)[0],
            terraform_validate=default_terraform_validate(
                Path(args.mirror) if args.mirror else None
            ),
            pause=pause,
        )
        print(json.dumps(doc["summary"], indent=2))
        if not doc["complete"]:
            print("Not complete: run the same command again later to continue.")
        return 0 if doc["complete"] else 2
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def _cmd_start(_args: argparse.Namespace) -> int:
    from cloudspartanx.start import talk

    try:
        talk(input, print)
    except KeyboardInterrupt:
        print("\nStopped. Nothing was changed.")
    return 0


def _cmd_snapshot_diff(args: argparse.Namespace) -> int:
    try:
        from cloudspartanx.set_views import ScanSet, diff_sets, format_set_diff, is_scan_set
        from cloudspartanx.snapshot import diff_snapshots, load_snapshot

        if is_scan_set(Path(args.old)) or is_scan_set(Path(args.new)):
            both = ScanSet(Path(args.old)), ScanSet(Path(args.new))
            sets = diff_sets(*both, now=clock.utc_now())
            print(json.dumps(sets, indent=2) if args.json else format_set_diff(sets))
            return 0
        old_snap = load_snapshot(Path(args.old))
        new_snap = load_snapshot(Path(args.new))
        diff = diff_snapshots(old_snap, new_snap, now=clock.utc_now())
        if args.json:
            print(json.dumps(diff.to_dict(), indent=2))
        else:
            d = diff.to_dict()["counts"]
            print(
                f"Snapshot state: {diff.state} | "
                f"added={d['added']} removed={d['removed']} "
                f"changed={d['changed']} unchanged={d['unchanged']} unknown={d['unknown']}"
            )
        return 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def _finding_states(args: argparse.Namespace) -> int:
    """``findings --data``: the states of findings, and what a person does with them."""
    from cloudspartanx.finding_states import Store

    if args.file:
        raise ValueError("--data takes --scan-set or --snapshot, not --file")
    store = Store(Path(args.data))
    if args.scan_set:
        from cloudspartanx.scan_set import load_scan_set

        _, snapshots = load_scan_set(Path(args.scan_set))
        for snap in snapshots:
            store.apply_scan(snap)
    if args.snapshot:
        from cloudspartanx.snapshot import load_snapshot

        store.apply_scan(load_snapshot(Path(args.snapshot)))
    if args.acknowledge:
        store.acknowledge(args.acknowledge)
    if args.approve_fix:
        store.approve_fix(args.approve_fix, args.by)
    if args.refuse_fix:
        store.refuse_fix(args.refuse_fix)
    store.save()
    lines = store.lines()
    if args.json:
        print(json.dumps({"findings": store.findings, "count": len(lines)}, indent=2))
        return 0
    print(f"Findings ({len(lines)}):")
    for line in lines:
        print(line)
    for line in _external_lines(Path(args.data)):
        print(line)
    return 0


_EXTERNAL_FILE = "external-findings.json"


def _external_lines(data_dir: Path) -> list[str]:
    path = data_dir / _EXTERNAL_FILE
    if not path.is_file():
        return []
    tools = json.loads(path.read_text(encoding="utf-8"))
    out = ["", "Findings of other tools. CloudSpartanX did not check these."]
    for tool, items in sorted(tools.items()):
        for item in sorted(items.values(), key=lambda i: (i["state"], i["rule"], i["location"])):
            out.append(
                f"  - {tool}: [{item['severity']}] {item['state']} {item['rule']}: "
                f"{item['title']} ({item['location']})"
            )
    return out


def _import_findings(args: argparse.Namespace) -> int:
    """``findings import FILE --data DIR``."""
    from cloudspartanx.findings_import import merge, read_file

    if len(args.words) != 2 or not args.data:
        raise ValueError("use: findings import FILE --data DIR [--complete]")
    reports = read_file(Path(args.words[1]))  # a broken file changes nothing
    data_dir = Path(args.data)
    data_dir.mkdir(parents=True, exist_ok=True)
    path = data_dir / _EXTERNAL_FILE
    tools = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    for report in reports:
        tools[report.tool], counts = merge(
            tools.get(report.tool, {}), report, complete=args.complete
        )
        print(
            f"{report.tool}: {counts['new']} new, {counts['seen']} seen again, "
            f"{counts['solved']} solved."
        )
    part = path.with_name(path.name + ".part")
    part.write_text(json.dumps(tools, sort_keys=True, indent=1), encoding="utf-8", newline="\n")
    part.replace(path)
    print("These are findings of another tool. They never make a Pass.")
    return 0


def _cmd_export_data(args: argparse.Namespace) -> int:
    """``export-data``: findings, resources and costs as CSV and Parquet."""
    try:
        from cloudspartanx.data_export import export

        if args.scan_set:
            from cloudspartanx.scan_set import load_scan_set, missing_parts

            data, snapshots = load_scan_set(Path(args.scan_set))
            gaps = missing_parts(data)
        else:
            from cloudspartanx.snapshot import load_snapshot

            snapshots, gaps = [load_snapshot(Path(args.snapshot))], []
        formats = ["csv", "parquet"] if args.format == "both" else [args.format]
        for name, count in export(Path(args.out), snapshots, formats).items():
            print(f"{name}: {count} rows")
        for gap in gaps:
            print(f"Not read: {gap}")
        print(f"Written to {args.out}")
        return 0
    except (ValueError, OSError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        hint = "make a snapshot with `cloudspartanx scan --snapshot-out FILE` and give that file"
        print(f"Next: {hint}", file=sys.stderr)
        return 3


def _cmd_findings(args: argparse.Namespace) -> int:
    try:
        if args.words:
            if args.words[0] != "import":
                raise ValueError("the only word after findings is import")
            return _import_findings(args)
        if args.data:
            return _finding_states(args)
        if args.acknowledge or args.approve_fix or args.refuse_fix or args.snapshot:
            raise ValueError("this needs --data")
        if not args.file and not args.scan_set:
            raise ValueError("give --file, --scan-set or --data")
        missing = False
        if args.scan_set:
            from cloudspartanx.scan_set import load_scan_set, missing_parts

            data, _snaps = load_scan_set(Path(args.scan_set))
            missing = bool(missing_parts(data))
        else:
            data = json.loads(Path(args.file).read_text(encoding="utf-8"))
        items = data.get("findings") if isinstance(data, dict) else data
        if not isinstance(items, list):
            raise ValueError("findings file must contain a list of findings")
        sev_filter = args.severity.lower() if args.severity else None
        type_filter = args.finding_type.upper() if args.finding_type else None
        filtered = []
        for item in items:
            f = item.get("finding", item) if isinstance(item, dict) else {}
            if sev_filter and str(f.get("severity", "")).lower() != sev_filter:
                continue
            if type_filter and str(f.get("finding_type", f.get("type", ""))).upper() != type_filter:
                continue
            filtered.append(item)
        if args.json:
            print(json.dumps({"findings": filtered, "count": len(filtered)}, indent=2))
        else:
            count = f"at least {len(filtered)}" if missing else str(len(filtered))
            print(f"Findings ({count}):")
            if args.scan_set:
                from cloudspartanx.scan_set import finding_line

                for item in filtered:
                    print(finding_line(item))
                for gap in missing_parts(data) if missing else []:
                    print(f"Not read: {gap}")
                return 0
            for item in filtered:
                f = item.get("finding", item) if isinstance(item, dict) else {}
                print(
                    f"  - [{f.get('severity', '?')}] "
                    f"{f.get('finding_type', f.get('type', '?'))}: {f.get('description', '')}"
                )
        return 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        if args.words:
            print(
                "Next: give a SARIF 2.1.0 or Security Hub file that exists: "
                "findings import FILE --data DIR",
                file=sys.stderr,
            )
        return 3


def _cmd_impact(args: argparse.Namespace) -> int:
    try:
        from cloudspartanx.dep_graph import build_graph, compute_impact, format_what_this_touches
        from cloudspartanx.snapshot import load_snapshot

        if bool(args.state) != bool(args.code):
            raise ValueError("give --state and --code together")
        source = args.snapshot or args.scan_set
        if bool(source) != bool(args.resource):
            raise ValueError("give --resource together with --snapshot or --scan-set")
        if not source:
            if not args.state:
                raise ValueError("give --snapshot or --scan-set, or --state with --code")
            return _impact_code(args)
        if args.scan_set:
            from cloudspartanx.set_views import ScanSet, impact_in_set

            scan = ScanSet(Path(args.scan_set))
            impact = impact_in_set(scan, args.resource, now=clock.utc_now())
            resources = [r for s in scan.snapshots for r in s.get("resources") or []]
        else:
            snap = load_snapshot(Path(args.snapshot))
            graph = build_graph(snap)
            impact = compute_impact(graph, args.resource, snapshot=snap, now=clock.utc_now())
            resources = snap.get("resources") or []
        if args.state:
            from cloudspartanx.code_map import read_code
            from cloudspartanx.state_links import link_resources_to_code
            from cloudspartanx.state_map import load_state_map

            keys = {args.resource} | {
                str(i["key"])
                for group in ("direct", "indirect", "unknown")
                for i in impact.get(group) or []
            }
            impact["code"] = link_resources_to_code(
                [r for r in resources if r.get("key") in keys],
                load_state_map(Path(args.state)),
                read_code(_code_folder(args.code)),
            )
        if args.json:
            print(json.dumps(impact, indent=2))
        else:
            print(format_what_this_touches(impact))
            if args.state:
                from cloudspartanx.state_links import format_code_line

                print("Where it is in the code:")
                for row in impact["code"]:
                    print(format_code_line(row))
        return 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def _code_folder(name: str) -> Path:
    if not Path(name).is_dir():
        raise ValueError(f"folder not found: {name}")
    return Path(name)


def _impact_code(args: argparse.Namespace) -> int:
    """``impact --state S --code C``: each resource of the state, with its file and line."""
    from cloudspartanx.code_map import read_code
    from cloudspartanx.state_links import format_code_line, link_state_to_code
    from cloudspartanx.state_map import load_state_map

    state = load_state_map(Path(args.state))
    rows = link_state_to_code(state, read_code(_code_folder(args.code)))
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        print("Resources in the state and where each one is in the code:")
        for row in rows:
            print(format_code_line(row))
        if not rows:
            print("  The state lists no resource.")
    return 0


def _cmd_guard(args: argparse.Namespace) -> int:
    try:
        from cloudspartanx.guard_policy import load_policy_yaml
        from cloudspartanx.snapshot import load_snapshot

        now = clock.utc_now()
        if args.guard_command == "explain":
            return _guard_explain(args, now)
        if args.guard_command == "starter":
            return _guard_starter(args)
        if args.guard_command == "check" and args.rules:
            return _guard_check_rules(args, now)
        if args.guard_command == "score":
            from cloudspartanx.watcher import WatchStore

            store = WatchStore(Path(args.data))
            try:
                replay = None
                if args.rules:
                    from cloudspartanx.guard_rules import load_rules_file

                    replay = load_rules_file(Path(args.rules))
                scores = store.score_rules(now=now, rules=replay)
            finally:
                store.close()
            print(json.dumps(scores, indent=2))
            return 0
        if args.guard_command == "check":
            from cloudspartanx.guard_inputs import check_policy_on_snapshot

            policy = load_policy_yaml(Path(args.policy).read_text(encoding="utf-8"))
            if args.scan_set:
                from cloudspartanx.set_views import ScanSet, check_rule, format_rule_result

                result = check_rule(policy, ScanSet(Path(args.scan_set)), now=now)
                print(format_rule_result(policy["name"], result))
                return {"clean": 0, "breach": 1}.get(result["status"], 2)
            result = check_policy_on_snapshot(policy, load_snapshot(Path(args.snapshot)), now=now)
            print(json.dumps(result, indent=2))
            return {"clean": 0, "breach": 1}.get(result["status"], 2)

        from cloudspartanx.guard_compare import compare_rules, replay_rule
        from cloudspartanx.guard_rules import load_rules_file

        rules = load_rules_file(Path(args.rules))
        snapshots = [load_snapshot(Path(p)) for p in args.snapshot]
        if args.guard_command == "compare":
            pairs = [(f"{n}. {r['words']}", r["policy"]) for n, r in enumerate(rules, start=1)]
            latest = max(snapshots, key=lambda s: str(s.get("captured_at")))
            print(json.dumps(compare_rules(pairs, latest, now=now), indent=2))
        else:
            out = [
                {"words": r["words"], **replay_rule(r["policy"], snapshots, now=now)} for r in rules
            ]
            print(json.dumps(out, indent=2))
        return 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def _guard_starter(args: argparse.Namespace) -> int:
    from cloudspartanx.guard_extra import STARTER_RULES, save_starter_rules

    if args.out:
        if not args.timezone:
            raise ValueError("give --timezone, for the weekend rule. For example Europe/Berlin")
        total = save_starter_rules(Path(args.out), args.timezone)
        print(f"Saved. {args.out} now holds {total} rule(s).")
        return 0
    for number, rule in enumerate(STARTER_RULES, 1):
        print(f"Rule {number}: {rule['title']}")
    print(
        "None of them is on. Save them with: cloudspartanx guard starter --out rules.json "
        "--timezone Europe/Berlin"
    )
    return 0


def _guard_check_rules(args: argparse.Namespace, now: Any) -> int:
    """Every rule of a rules file on one snapshot or on a scan set."""
    from cloudspartanx.guard_inputs import check_policy_on_snapshot
    from cloudspartanx.guard_rules import load_rules_file
    from cloudspartanx.set_views import ScanSet, check_rule, format_rule_result
    from cloudspartanx.snapshot import load_snapshot

    statuses = []
    for rule in load_rules_file(Path(args.rules)):
        name = rule["policy"]["name"]
        if args.scan_set:
            result = check_rule(rule["policy"], ScanSet(Path(args.scan_set)), now=now)
            statuses.append(result["status"])
            print(format_rule_result(name, result))
            continue
        snapshot = load_snapshot(Path(args.snapshot))
        result = check_policy_on_snapshot(rule["policy"], snapshot, now=now)
        statuses.append(result["status"])
        print(
            f"{name}: {result['status']}: {len(result['breaches'])} breaking resource(s), "
            f"{len(result['not_checked'])} not judged"
        )
        ids = {r.get("key"): r.get("aws_id") for r in snapshot.get("resources") or []}

        def called(item: dict[str, Any], ids: dict[Any, Any] = ids) -> str:
            key = item.get("ResourceKey")
            return str(ids.get(key) or key)

        for found in result["breaches"]:
            print(f"  Breaking: {called(found)}")
        for item in result["not_checked"]:
            print(f"  Not judged: {called(item['resource'])}: {item.get('reason', 'not read')}")
        for item in result["notes"]:
            print(f"  Note: {called(item['resource'])}: {item['reason']}")
    if "breach" in statuses:
        return 1
    return 2 if "not_checked" in statuses else 0


def _guard_explain(args: argparse.Namespace, now: Any) -> int:
    """Show what a sentence would check: 0 is a proven rule, 2 a question or a refusal."""
    from cloudspartanx.guard_clouds import NAMES as CLOUD_NAMES
    from cloudspartanx.guard_rules import add_to_rules_file, prepare_rule, run_rule
    from cloudspartanx.guard_words import read_rule
    from cloudspartanx.snapshot import load_snapshot

    snap = load_snapshot(Path(args.snapshot)) if args.snapshot else None
    reader = "program"
    if args.model:
        from cloudspartanx.fixer import make_provider
        from cloudspartanx.guard_ai import read_rule_with_ai

        provider, _, model_name, notice = make_provider(args.model)
        print(notice)
        reading, reader = read_rule_with_ai(
            args.rule, provider, model_name=model_name, snapshot=snap
        )
    else:
        reading = read_rule(args.rule, snapshot=snap)
    if reading.status != "rule":
        print(f"{'Question' if reading.status == 'question' else 'Refused'}: {reading.message}")
        for opt in reading.options:
            count = opt.get("matches")
            print(f"  - {opt['label']}" + (f" (finds {count} now)" if count is not None else ""))
        return 2
    rule = prepare_rule(reading.template, reading.params)
    print(f"Your words:     {args.rule}")
    print(f"It checks this: {rule['plain']}")
    print(f"It counts for:  {', '.join(CLOUD_NAMES[c] for c in rule['clouds'])}")
    if reader == "ai":
        print("An AI model chose the kind of rule. Read the line above with care.")
    print("Proven on made-up examples, for instance:")
    for example in rule["examples"]:
        print(f"  - {example['case']}: {example['actual']}")
    if snap is not None:
        short = run_rule(rule["policy"], snap, now=now)[0]
        print(
            f"In this snapshot: {short['status']} ({short['breaches']} found, "
            f"{short['not_checked']} not checked)"
        )
    if args.out:
        total = add_to_rules_file(Path(args.out), args.rule, rule, args.severity)
        print(f"Added to {args.out}, which now holds {total} rule(s).")
    return 0


def _cmd_change(args: argparse.Namespace) -> int:
    try:
        from cloudspartanx.change_command import format_change, run_change

        provider, model_name = None, ""
        if args.model:
            from cloudspartanx.fixer import make_provider

            provider, _, model_name, notice = make_provider(args.model)
            if notice:
                print(notice)
        if bool(args.snapshot) != bool(args.state):
            raise ValueError("the impact needs both --snapshot and --state")
        result = run_change(
            Path(args.code),
            args.request,
            output_dir=Path(args.output) if args.output else None,
            github=args.github,
            base_branch=args.base,
            snapshot=Path(args.snapshot) if args.snapshot else None,
            state=Path(args.state) if args.state else None,
            provider=provider,
            model_name=model_name,
        )
        print(format_change(result))
        return result.exit_code
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def _cmd_cost(args: argparse.Namespace) -> int:
    try:
        from cloudspartanx.cost import estimate_code

        estimate = estimate_code(Path(args.code))
        if args.json:
            print(json.dumps(estimate.to_dict() if estimate else None, indent=2))
        else:
            print(f"Cost: {estimate.label if estimate else 'nothing with a price in this code'}")
        return 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def _cmd_ask(args: argparse.Namespace) -> int:
    try:
        from cloudspartanx.assistant import ProjectFacts, ask, load_findings
        from cloudspartanx.guard_rules import load_rules_file
        from cloudspartanx.snapshot import load_snapshot

        facts = ProjectFacts(
            snapshot=load_snapshot(Path(args.snapshot)) if args.snapshot else None,
            rules=load_rules_file(Path(args.guard_rules)) if args.guard_rules else None,
            code_dir=Path(args.code) if args.code else None,
            now=clock.utc_now(),
        )
        if args.scan_set:
            from cloudspartanx.set_views import ScanSet

            if args.snapshot:
                raise ValueError("give --snapshot or --scan-set, not both")
            facts.scan_set = ScanSet(Path(args.scan_set))
        # A snapshot file holds its findings, unless a file with findings is named.
        listed = args.findings or args.snapshot
        facts.findings = load_findings(Path(listed)) if listed else None
        if facts.scan_set and not args.findings:
            facts.findings = facts.scan_set.findings()
        provider, model_name = None, ""
        if args.model:
            from cloudspartanx.fixer import make_provider

            provider, _, model_name, notice = make_provider(args.model)
            if notice:
                print(notice)
        answer = ask(args.question, facts, provider=provider, model_name=model_name)
        print(answer.text)
        if answer.sources:
            print("Sources: " + ", ".join(answer.sources[:20]))
        return 0 if answer.status == "ok" else 2
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def _cmd_mcp(args: argparse.Namespace) -> int:
    try:
        from cloudspartanx.mcp_server import build_server

        build_server([Path(r) for r in args.root]).run("stdio")
        return 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cloudspartanx",
        description="Find AWS security problems, propose Terraform fixes, and prove them safe.",
    )
    parser.add_argument(
        "--log",
        choices=("plain", "json"),
        default="plain",
        help="Structured logging format (stderr)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Compare two Terraform folders (Pass/Block/Not checked)")
    p_check.add_argument("--old", required=True, help="Path to the old (baseline) Terraform folder")
    p_check.add_argument(
        "--new", required=True, help="Path to the new (candidate) Terraform folder"
    )
    p_check.add_argument("--json", help="Optional path to write the JSON report")
    p_check.add_argument(
        "--download-modules",
        action="store_true",
        help="Safely download allowlisted modules into temporary copies before checking",
    )
    p_check.set_defaults(func=_cmd_check)

    p_scan = sub.add_parser("scan", help="Scan AWS and match findings to Terraform code")
    p_scan.add_argument("--code", help="Path to the Terraform code folder")
    p_scan.add_argument("--fake", action="store_true", help="Use in-process simulated AWS (moto)")
    p_scan.add_argument("--aws", action="store_true", help="Read-only scan of an AWS account")
    p_scan.add_argument("--azure", action="store_true", help="Read-only scan of Azure")
    p_scan.add_argument(
        "--subscription", action="append", help="Azure subscription id (may be repeated)"
    )
    p_scan.add_argument("--gcp", action="store_true", help="Read-only scan of Google Cloud")
    p_scan.add_argument(
        "--project", action="append", help="Google Cloud project id (may be repeated)"
    )
    p_scan.add_argument("--profile", help="AWS profile name for --aws")
    p_scan.add_argument(
        "--disks-need-own-key",
        action="store_true",
        help="With --azure: a disk without a key of your own is a problem",
    )
    p_scan.add_argument("--region", action="append", help="AWS region (may be repeated)")
    p_scan.add_argument("--all-regions", action="store_true", help="Scan all opted-in AWS regions")
    p_scan.add_argument("--out", help="Output folder for cloudspartanx-scan-set-1")
    p_scan.add_argument("--connections", help="Scan every connection of this connections.toml")
    p_scan.add_argument("--state", help="Path to a Terraform state file (required with --aws)")
    p_scan.add_argument("--state-s3", help="S3 URI (s3://bucket/key) of the Terraform state file")
    p_scan.add_argument("--findings-out", help="Write masked cloudspartanx-findings-1 JSON file")
    p_scan.add_argument("--snapshot-out", help="Write cloudspartanx-snapshot-1 JSON file")
    p_scan.add_argument("--guard-rules", help="Also run the guard rules of this file")
    p_scan.add_argument(
        "--tags", help="Tag names a snapshot keeps, instead of Owner,Environment,Project,ExpiresOn"
    )
    p_scan.add_argument("--json", help="Optional path to write the JSON findings")
    p_scan.add_argument("--data", help="Folder that keeps the states of findings")
    p_scan.set_defaults(func=_cmd_scan)

    p_conn = sub.add_parser("connect", help="Manage multi-account read-only AWS connections")
    conn_sub = p_conn.add_subparsers(dest="connect_cmd", required=True)
    conn_sub.add_parser("new-id", help="Print a random external ID (saves nothing)")
    p_conn_tpl = conn_sub.add_parser(
        "template", help="Write a CloudFormation template for the read-only role"
    )
    p_conn_tpl.add_argument(
        "--trusted-account", required=True, help="12-digit trusted AWS account ID"
    )
    p_conn_tpl.add_argument("--out", help="Optional output file path")
    p_conn_chk = conn_sub.add_parser("check", help="Check connections in connections.toml")
    p_conn_chk.add_argument("--file", default="connections.toml", help="Path to connections.toml")
    p_conn_chk.add_argument("--region", help="Override probe region")
    p_conn_chk.add_argument("--fake", action="store_true", help="Use moto simulated AWS")
    p_conn_chk.add_argument("--json", action="store_true", help="Print JSON output")
    p_conn.set_defaults(func=_cmd_connect)

    p_fix = sub.add_parser("fix", help="Run the AI fixer loop (max 3 tries)")
    p_fix.add_argument("--code", required=True, help="Path to the Terraform code folder")
    p_fix.add_argument("--address", help="Matched Terraform resource address")
    p_fix.add_argument("--findings", help="Validated findings JSON file (selects open-SSH finding)")
    p_fix.add_argument(
        "--model", default="scripted", help="scripted, ollama:<model>, or gemini:<model>"
    )
    p_fix.add_argument("--mirror", help="Path to hashicorp/aws 6.53.0 provider mirror")
    p_fix.add_argument("--fake", action="store_true", help="Use simulated mode (Phase 1)")
    p_fix.add_argument(
        "--notes",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Show documentation notes to the model (RAG)",
    )
    p_fix.add_argument(
        "--explain",
        action="store_true",
        help="Ask the model for a checked plain-text explanation (off by default)",
    )
    p_fix.set_defaults(func=_cmd_fix)

    p_ff = sub.add_parser(
        "fix-findings", help="Fix findings from a cloudspartanx-findings-1 file (3 by default)"
    )
    p_ff.add_argument("--findings", required=True, help="Validated findings JSON file")
    p_ff.add_argument("--code", required=True, help="Path to the Terraform code folder")
    p_ff.add_argument(
        "--model", default="scripted", help="scripted, ollama:<model>, gemini:<model>"
    )
    p_ff.add_argument("--mirror", help="Path to hashicorp/aws 6.53.0 provider mirror")
    p_ff.add_argument("--base-branch", default="main", help="Target branch for pull requests")
    p_ff.add_argument("--repo-root", help="Repository root for pull requests")
    p_ff.add_argument("--dry-run", action="store_true", help="Do not open GitHub pull requests")
    p_ff.add_argument(
        "--limit", type=int, default=3, choices=range(1, 11), help="Most fixes of one run"
    )
    p_ff.add_argument("--allowed-range", help="Addresses that may still use an open port")
    p_ff.add_argument("--out", help="Also write each change and pull request text here")
    p_ff.add_argument("--data", help="Folder that keeps the states of findings")
    p_ff.set_defaults(func=_cmd_fix_findings)

    p_prop = sub.add_parser("propose", help="Re-verify a fix and prepare a pull request")
    p_prop.add_argument("--old", required=True, help="Original Terraform folder")
    p_prop.add_argument(
        "--fix", help="Path to a fix artifact directory (.cloudspartanx/fixes/<id>)"
    )
    p_prop.add_argument("--new", help="Fixed Terraform folder (when --fix is not used)")
    p_prop.add_argument("--sg", help="Target aws_security_group address")
    p_prop.add_argument("--model", default="scripted", help="Model name recorded in PR text")
    p_prop.add_argument("--summary", help="Plain-word summary of what was wrong")
    p_prop.add_argument("--output", help="Directory for --dry-run diff and PR text")
    p_prop.add_argument("--dry-run", action="store_true", default=True, help="Write diff/text only")
    p_prop.add_argument("--github", action="store_true", help="Open a GitHub pull request using gh")
    p_prop.add_argument("--repo-root", help="Repository root for --github")
    p_prop.add_argument("--target-subdir", help="Subdirectory inside repo for --github")
    p_prop.add_argument("--non-demo", action="store_true", help="Target main instead of demo-live")
    p_prop.add_argument(
        "--explain",
        action="store_true",
        help="Ask the model for a checked plain-text explanation (off by default)",
    )
    p_prop.set_defaults(func=_cmd_propose)

    p_ver = sub.add_parser("verify", help="Second scan after deploy to mark a fix trusted")
    p_ver.add_argument("--code", required=True, help="Deployed Terraform folder")
    p_ver.add_argument("--sg", required=True, help="Target aws_security_group address")
    p_ver.add_argument("--fake", action="store_true", help="Use in-process simulated AWS (moto)")
    p_ver.add_argument("--aws", action="store_true", help="Read-only verify against an AWS account")
    p_ver.add_argument("--profile", help="AWS profile name for --aws")
    p_ver.add_argument("--region", help="AWS region for --aws")
    p_ver.add_argument("--state", help="Path to a Terraform state file (required with --aws)")
    p_ver.set_defaults(func=_cmd_verify)

    p_mod = sub.add_parser("modules", help="Validate and download Terraform modules safely")
    p_mod.add_argument("--code", required=True, help="Path to the Terraform code folder")
    p_mod.set_defaults(func=_cmd_modules)

    p_demo = sub.add_parser("demo", help="Run the full loop on a copy of demo/terraform")
    p_demo.add_argument(
        "--modules", action="store_true", help="Run on demo/terraform-modules (Phase 2)"
    )
    p_demo.add_argument("--mirror", help="Path to hashicorp/aws 6.53.0 provider mirror")
    p_demo.add_argument("--history", help="Path to history.jsonl")
    p_demo.add_argument("--export", help="Path to write the run for the dashboard (JSON)")
    p_demo.set_defaults(func=_cmd_demo)

    p_exp = sub.add_parser("export", help="Write a saved fix as a file for the dashboard")
    p_exp.add_argument("--fix", required=True, help="Saved fix (.cloudspartanx/fixes/<id>)")
    p_exp.add_argument("--out", default="run.json", help="Path of the JSON file")
    p_exp.set_defaults(func=_cmd_export)

    p_eval = sub.add_parser("eval", help="Test the fixer with a real model, with and without notes")
    p_eval.add_argument(
        "what",
        nargs="*",
        help="all | marks FILE | report FILE | sheet FILE | count SHEET | training | compare A B",
    )
    p_eval.add_argument("--model", help="ollama:<model> or gemini:<model>")
    p_eval.add_argument(
        "--open-hidden", action="store_true", help="all: also the hidden questions, once per model"
    )
    p_eval.add_argument("--data", help="training: a folder with training data to check too")
    p_eval.add_argument("--marks", help="marks: another file than evals/PASS_MARKS.md")
    p_eval.add_argument("--current", help="marks: the result file of the model in use now")
    p_eval.add_argument("--cases", default="evals/cases.json", help="Path to the cases file")
    p_eval.add_argument("--only", help="Run only these case ids, separated by commas")
    p_eval.add_argument("--repo-root", default=".", help="Folder that holds demo/")
    p_eval.add_argument("--out", help="Result file; finished runs in it are not repeated")
    p_eval.add_argument("--mirror", help="Path to hashicorp/aws 6.53.0 provider mirror")
    p_eval.add_argument("--pause", type=float, help="Seconds to wait before each model call")
    p_eval.set_defaults(func=_cmd_eval)

    p_snap = sub.add_parser("snapshot", help="Work with local snapshot files (no server)")
    snap_sub = p_snap.add_subparsers(dest="snapshot_command", required=True)
    p_snap_diff = snap_sub.add_parser("diff", help="Compare two snapshot JSON files")
    p_snap_diff.add_argument("--old", required=True, help="Path to the older snapshot JSON file")
    p_snap_diff.add_argument("--new", required=True, help="Path to the newer snapshot JSON file")
    p_snap_diff.add_argument("--json", action="store_true", help="Output JSON")
    p_snap_diff.set_defaults(func=_cmd_snapshot_diff)

    p_find = sub.add_parser("findings", help="List and filter findings from a local JSON file")
    source = p_find.add_mutually_exclusive_group()
    source.add_argument("--file", help="Path to a findings JSON file")
    source.add_argument("--scan-set", help="Scan set folder or scan-set.json")
    source.add_argument("--snapshot", help="With --data: take in one snapshot file")
    p_find.add_argument("--data", help="Folder that keeps the states of findings")
    p_find.add_argument("--acknowledge", metavar="ID", help="With --data: you have seen it")
    p_find.add_argument("--approve-fix", metavar="ID", help="With --data: approve its fix")
    p_find.add_argument("--refuse-fix", metavar="ID", help="With --data: refuse its fix")
    p_find.add_argument("--by", default="", help="Who approves")
    p_find.add_argument("--severity", help="Filter by severity (High, Medium, Low)")
    p_find.add_argument("--type", dest="finding_type", help="Filter by finding type")
    p_find.add_argument("--json", action="store_true", help="Output JSON")
    p_find.add_argument(
        "words", nargs="*", help="import FILE: take in a SARIF or Security Hub file of another tool"
    )
    p_find.add_argument(
        "--complete", action="store_true", help="With import: the file holds all of that tool"
    )
    p_find.set_defaults(func=_cmd_findings)

    p_data = sub.add_parser("export-data", help="Write findings, resources and costs as tables")
    data_source = p_data.add_mutually_exclusive_group(required=True)
    data_source.add_argument("--snapshot", help="Path to a snapshot file")
    data_source.add_argument("--scan-set", help="Scan set folder or scan-set.json")
    p_data.add_argument("--out", required=True, help="Folder for the files")
    p_data.add_argument("--format", choices=["csv", "parquet", "both"], default="both")
    p_data.set_defaults(func=_cmd_export_data)

    p_imp = sub.add_parser("impact", help="Show what depends on a resource in a snapshot")
    source = p_imp.add_mutually_exclusive_group()
    source.add_argument("--snapshot", help="Path to cloudspartanx-snapshot-1 JSON")
    source.add_argument("--scan-set", help="Scan set folder or scan-set.json")
    p_imp.add_argument("--resource", help="Resource key (with --scan-set also an ID or name)")
    p_imp.add_argument("--state", help="Terraform state file (only addresses and IDs are read)")
    p_imp.add_argument("--code", help="Folder with the Terraform code, to show file and line")
    p_imp.add_argument("--json", action="store_true", help="Output JSON")
    p_imp.set_defaults(func=_cmd_impact)

    p_guard = sub.add_parser("guard", help="Evaluate guard policy rules against snapshots")
    guard_sub = p_guard.add_subparsers(dest="guard_command", required=True)
    p_gc = guard_sub.add_parser("check", help="Check a guard policy YAML against a snapshot JSON")
    source = p_gc.add_mutually_exclusive_group(required=True)
    source.add_argument("--snapshot", help="Path to cloudspartanx-snapshot-1 JSON")
    source.add_argument("--scan-set", help="Scan set folder or scan-set.json")
    what = p_gc.add_mutually_exclusive_group(required=True)
    what.add_argument("--rules", help="Rules file: every rule in it is checked")
    what.add_argument("--policy", help="Path to guard policy YAML")
    p_gc.set_defaults(func=_cmd_guard)
    p_ge = guard_sub.add_parser("explain", help="Show what a rule in plain English would check")
    p_ge.add_argument("--rule", required=True, help="The rule, for example 'no database is public'")
    p_ge.add_argument("--snapshot", help="Try it on this snapshot, and look up named resources")
    p_ge.add_argument("--model", help="Ask this AI model when the program does not understand")
    p_ge.add_argument("--out", help="Add the proven rule to this rules file")
    p_ge.add_argument("--severity", choices=("Critical", "High", "Medium", "Low"), default="Medium")
    p_ge.set_defaults(func=_cmd_guard)
    for cmd, text in (
        ("compare", "Find rules that find nothing, the same, or partly the same"),
        ("replay", "Show what the rules would have found in older snapshots"),
    ):
        p_gx = guard_sub.add_parser(cmd, help=text)
        p_gx.add_argument("--rules", required=True, help="Rules file made with guard explain --out")
        p_gx.add_argument("--snapshot", required=True, nargs="+", help="Snapshot JSON files")
        p_gx.set_defaults(func=_cmd_guard)

    p_gs = guard_sub.add_parser("starter", help="Show 6 ready starter rules (all off by default)")
    p_gs.add_argument("--out", help="Save the six rules into this rules file")
    p_gs.add_argument("--timezone", help="Time zone of the weekend rule, for --out")
    p_gs.set_defaults(func=_cmd_guard)
    p_gsc = guard_sub.add_parser("score", help="Score rule usefulness from saved watcher history")
    p_gsc.add_argument("--data", required=True, help="Watcher data folder with watcher.db")
    p_gsc.add_argument("--rules", help="Optional rules file path")
    p_gsc.set_defaults(func=_cmd_guard)

    p_watch = sub.add_parser("watch", help="Run the continuous guard watcher")
    p_watch.add_argument("--data", help="Watcher data folder (SQLite state)")
    p_watch.add_argument("--connections", help="Path to connections.toml")
    p_watch.add_argument("--rules", help="Optional rules JSON file")
    p_watch.add_argument("--every", default="15m", help="Check interval (e.g. 15m)")
    p_watch.add_argument("--once", action="store_true", help="Run one round and exit")
    p_watch.add_argument("--fake", action="store_true", help="Use simulated AWS (moto)")
    p_watch.add_argument(
        "--project", help="Scan at once when the API has a wish (CSX_API_URL, CSX_API_TOKEN)"
    )
    p_watch.add_argument("--aws", action="store_true", help="Read a real AWS account")
    p_watch.add_argument("--profile", help="AWS profile name, with --aws")
    p_watch.add_argument("--azure", action="store_true", help="Read Azure subscriptions")
    p_watch.add_argument("--gcp", action="store_true", help="Read Google Cloud projects")
    p_watch.add_argument(
        "--gcp-project", action="append", help="Google Cloud project id (may be repeated)"
    )
    p_watch.add_argument(
        "--subscription", action="append", help="Azure subscription id (may be repeated)"
    )
    p_watch.add_argument("--region", action="append", help="Region to watch (can be repeated)")
    p_watch.add_argument(
        "--warn-at", type=float, default=75.0, help="Warn at this percent of an hour limit"
    )
    p_watch.add_argument("--include-names", action="store_true", help="Include resource names")
    p_watch.add_argument("--settings", help="Settings file with budget and currency")
    watch_sub = p_watch.add_subparsers(dest="watch_command")
    p_ws = watch_sub.add_parser("snooze", help="Snooze one rule+resource (max 30 days)")
    p_ws.add_argument("--data", required=True, help="Watcher data folder")
    p_ws.add_argument("--rule", required=True, help="Rule ID")
    p_ws.add_argument("--resource", required=True, help="Resource key")
    p_ws.add_argument("--until", required=True, help="ISO UTC end timestamp")
    p_ws.add_argument("--reason", required=True, help="Short reason")
    p_ws.set_defaults(func=_cmd_watch)
    p_wst = watch_sub.add_parser("status", help="Show the problems that are not solved")
    p_wst.add_argument("--data", required=True, help="Watcher data folder")
    p_wst.set_defaults(func=_cmd_watch)
    p_wt = watch_sub.add_parser("test-message", help="Send one test message to configured channels")
    p_wt.add_argument("--text", default="CloudSpartanX test message", help="Message body")
    p_wt.set_defaults(func=_cmd_watch)
    p_watch.set_defaults(func=_cmd_watch)

    p_chg = sub.add_parser("change", help="Turn a wish in plain words into a checked change")
    p_chg.add_argument("--code", required=True, help="Folder with the Terraform code")
    p_chg.add_argument("--request", required=True, help="For example: double my EC2 instances")
    p_chg.add_argument("--output", help="Folder for patch.diff and the pull request text")
    p_chg.add_argument("--github", action="store_true", help="Open a pull request, only on a Pass")
    p_chg.add_argument("--base", default="main", help="Branch the pull request goes to")
    p_chg.add_argument("--snapshot", help="Snapshot JSON, to show what the change touches")
    p_chg.add_argument("--state", help="Terraform state file, to find the server in the snapshot")
    p_chg.add_argument("--model", help="AI model for requests the program cannot read")
    p_chg.set_defaults(func=_cmd_change)

    p_cost = sub.add_parser("cost", help="Estimate what Terraform code costs per month")
    p_cost.add_argument("--code", required=True, help="Folder with the Terraform code")
    p_cost.add_argument("--json", action="store_true", help="Print JSON")
    p_cost.set_defaults(func=_cmd_cost)

    money_cli.add_parser(sub)

    guardian_cli.add_parser(sub)

    p_pf = sub.add_parser("plan-fix", help="Deterministic auto-fix or plan-only for one attribute")
    p_pf.add_argument("--resource-type", required=True, help="e.g. aws_db_instance")
    p_pf.add_argument("--attribute", required=True, help="e.g. publicly_accessible")
    p_pf.add_argument("--file", help="Terraform file path")
    p_pf.add_argument("--name", help="Name of the resource, when the file has more than one")
    p_pf.add_argument(
        "--dynamic", action="store_true", help="Value comes from variable/module/loop"
    )
    p_pf.set_defaults(func=_cmd_plan_fix)

    p_ask = sub.add_parser("ask", help="Ask a question about findings, impact, rules or cost")
    p_ask.add_argument("question")
    p_ask.add_argument("--findings", help="JSON file with findings")
    p_ask.add_argument("--snapshot", help="Snapshot JSON file")
    p_ask.add_argument("--scan-set", help="Scan set folder or scan-set.json")
    p_ask.add_argument("--guard-rules", help="JSON file with guard rules")
    p_ask.add_argument("--code", help="Folder with the Terraform code")
    p_ask.add_argument("--model", help="AI model that may choose which question this is")
    p_ask.set_defaults(func=_cmd_ask)

    p_ai = sub.add_parser("ai", help="The AI tasks, and the search over notes and prices")
    ai_sub = p_ai.add_subparsers(dest="ai_command", required=True)
    p_ai_tasks = ai_sub.add_parser("tasks", help="List every AI task. No other task can run")
    p_ai_tasks.add_argument("--json", action="store_true", help="Output JSON")
    p_ai_tasks.set_defaults(func=_cmd_ai)
    p_ai_search = ai_sub.add_parser("search", help="Find notes, price tables and bill lines")
    p_ai_search.add_argument("query", nargs="?")
    p_ai_search.add_argument("--measure", help="Questions file, such as evals/search.json")
    p_ai_search.set_defaults(func=_cmd_ai)

    p_mcp = sub.add_parser("mcp", help="Read-only MCP server on standard input and output")
    p_mcp.add_argument(
        "--root", action="append", required=True, help="Folder it may read (can be repeated)"
    )
    p_mcp.set_defaults(func=_cmd_mcp)

    p_start = sub.add_parser("start", help="A few questions, then your next three commands")
    p_start.set_defaults(func=_cmd_start)

    from cloudspartanx.approval_cli import add_commands
    from cloudspartanx.stages import add_commands as add_stages

    add_stages(sub)
    azure_cli.add_parser(sub)
    gcp_cli.add_parser(sub)

    add_commands(sub)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    import time
    import uuid

    from cloudspartanx.slog import log_step

    # A name from a cloud may hold a character that a Windows pipe cannot write.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    parser = build_parser()
    args = parser.parse_args(argv)
    run_id = uuid.uuid4().hex[:12]
    started = time.monotonic()
    rc = int(args.func(args))
    log_step(
        run_id=run_id,
        step=str(args.command),
        result="ok" if rc == 0 else f"exit_{rc}",
        duration_ms=(time.monotonic() - started) * 1000.0,
        enabled=(args.log == "json"),
    )
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
