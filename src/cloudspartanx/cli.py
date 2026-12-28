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


def _cmd_scan(args: argparse.Namespace) -> int:
    if bool(args.fake) == bool(args.aws):
        print("Error: give exactly one of --fake or --aws", file=sys.stderr)
        return 3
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
            parse_s3_uri,
            write_findings_file,
        )
        from cloudspartanx.state_map import load_state_map

        code_dir = Path(args.code)
        gh_token = os.environ.get("GH_TOKEN", "") or os.environ.get("GITHUB_TOKEN", "")
        gh_repo = os.environ.get("GITHUB_REPOSITORY", "")
        if gh_token and gh_repo:
            is_private = detect_repo_private(gh_repo, gh_token)
        else:
            is_private = os.environ.get("CSX_REPO_PRIVATE", "").lower() == "true"

        if args.fake:
            from moto import mock_aws

            from cloudspartanx.fake_aws import simulated_deploy

            with mock_aws():
                deployed = simulated_deploy(code_dir)
                scan = scan_aws(deployed.session, include_extended=bool(args.snapshot_out))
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

            session = create_read_only_session(profile=args.profile, region=args.region)
            last4, region = account_last4_and_region(session)
            banner = f"Scanning AWS account ...{last4} (region: {region}, read-only)."
            scan = scan_aws(session, allow_real_aws=True, include_extended=bool(args.snapshot_out))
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

        if args.snapshot_out:
            from cloudspartanx.identity import make_account_ref
            from cloudspartanx.snapshot import build_snapshot, write_snapshot

            acct_ref = make_account_ref(account_id_for_snap)
            snap = build_snapshot(
                scan.inventory,
                account_ref=acct_ref,
                region=region_for_snap,
                coverage=scan.coverage,
                not_checked=scan.not_checked,
            )
            write_snapshot(snap, Path(args.snapshot_out))

        fdoc = build_findings_file(matched, scan.not_checked, is_private=is_private)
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
        return 2 if scan.not_checked else 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def _cmd_fix(args: argparse.Namespace) -> int:
    try:
        from cloudspartanx.fixer import PASS, run_fix_loop, save_fix_artifact
        from cloudspartanx.rag import RAG_DEFAULT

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


def _cmd_eval(args: argparse.Namespace) -> int:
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


def _cmd_snapshot_diff(args: argparse.Namespace) -> int:
    try:
        from datetime import UTC, datetime

        from cloudspartanx.snapshot import diff_snapshots, load_snapshot

        old_snap = load_snapshot(Path(args.old))
        new_snap = load_snapshot(Path(args.new))
        diff = diff_snapshots(old_snap, new_snap, now=datetime.now(UTC))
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


def _cmd_findings(args: argparse.Namespace) -> int:
    try:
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
            print(f"Findings ({len(filtered)}):")
            for item in filtered:
                f = item.get("finding", item) if isinstance(item, dict) else {}
                print(
                    f"  - [{f.get('severity', '?')}] "
                    f"{f.get('finding_type', f.get('type', '?'))}: {f.get('description', '')}"
                )
        return 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def _cmd_impact(args: argparse.Namespace) -> int:
    try:
        from datetime import UTC, datetime

        from cloudspartanx.dep_graph import build_graph, compute_impact, format_what_this_touches
        from cloudspartanx.snapshot import load_snapshot

        snap = load_snapshot(Path(args.snapshot))
        graph = build_graph(snap)
        impact = compute_impact(graph, args.resource, snapshot=snap, now=datetime.now(UTC))
        if args.json:
            print(json.dumps(impact, indent=2))
        else:
            print(format_what_this_touches(impact))
        return 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def _cmd_guard(args: argparse.Namespace) -> int:
    try:
        from datetime import UTC, datetime

        from cloudspartanx.guard_eval import evaluate_guard_policy
        from cloudspartanx.guard_policy import load_policy_yaml
        from cloudspartanx.snapshot import load_snapshot, snapshot_freshness

        policy = load_policy_yaml(Path(args.policy).read_text(encoding="utf-8"))
        snap = load_snapshot(Path(args.snapshot))
        now = datetime.now(UTC)
        state = snapshot_freshness(snap, now=now)
        res_map = {
            "aws.ec2": ("ec2", "instance"),
            "aws.security-group": ("ec2", "security_group"),
            "aws.rds": ("rds", "db_instance"),
            "aws.ebs": ("ec2", "volume"),
            "aws.s3": ("s3", "bucket"),
        }
        want_svc, want_type = res_map.get(str(policy.get("resource")), ("", ""))
        resources: list[dict[str, object]] = []
        for r in snap.get("resources") or []:
            if r.get("service") == want_svc and r.get("resource_type") == want_type:
                attrs = dict(r.get("attributes") or {})
                attrs["Name"] = r.get("name")
                resources.append(attrs)
        result = evaluate_guard_policy(policy, resources, now=now, snapshot_state=state)
        print(json.dumps(result, indent=2))
        if result["status"] == "clean":
            return 0
        if result["status"] == "breach":
            return 1
        return 2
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
    p_scan.add_argument("--code", required=True, help="Path to the Terraform code folder")
    p_scan.add_argument("--fake", action="store_true", help="Use in-process simulated AWS (moto)")
    p_scan.add_argument("--aws", action="store_true", help="Read-only scan of an AWS account")
    p_scan.add_argument("--profile", help="AWS profile name for --aws")
    p_scan.add_argument("--region", help="AWS region for --aws")
    p_scan.add_argument("--state", help="Path to a Terraform state file (required with --aws)")
    p_scan.add_argument("--state-s3", help="S3 URI (s3://bucket/key) of the Terraform state file")
    p_scan.add_argument("--findings-out", help="Write masked cloudspartanx-findings-1 JSON file")
    p_scan.add_argument("--snapshot-out", help="Write cloudspartanx-snapshot-1 JSON file")
    p_scan.add_argument("--json", help="Optional path to write the JSON findings")
    p_scan.set_defaults(func=_cmd_scan)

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
        "fix-findings", help="Fix up to 3 findings from a cloudspartanx-findings-1 file"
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
    p_eval.add_argument("--model", required=True, help="ollama:<model> or gemini:<model>")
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
    p_find.add_argument("--file", required=True, help="Path to a findings JSON file")
    p_find.add_argument("--severity", help="Filter by severity (High, Medium, Low)")
    p_find.add_argument("--type", dest="finding_type", help="Filter by finding type")
    p_find.add_argument("--json", action="store_true", help="Output JSON")
    p_find.set_defaults(func=_cmd_findings)

    p_imp = sub.add_parser("impact", help="Show what depends on a resource in a snapshot")
    p_imp.add_argument("--snapshot", required=True, help="Path to cloudspartanx-snapshot-1 JSON")
    p_imp.add_argument("--resource", required=True, help="Resource key")
    p_imp.add_argument("--json", action="store_true", help="Output JSON")
    p_imp.set_defaults(func=_cmd_impact)

    p_guard = sub.add_parser("guard", help="Evaluate guard policy rules against snapshots")
    guard_sub = p_guard.add_subparsers(dest="guard_command", required=True)
    p_gc = guard_sub.add_parser("check", help="Check a guard policy YAML against a snapshot JSON")
    p_gc.add_argument("--snapshot", required=True, help="Path to cloudspartanx-snapshot-1 JSON")
    p_gc.add_argument("--policy", required=True, help="Path to guard policy YAML")
    p_gc.set_defaults(func=_cmd_guard)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    import time
    import uuid

    from cloudspartanx.slog import log_step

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
