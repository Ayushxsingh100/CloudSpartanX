"""Command-line entry point for CloudSpartanX."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from moto import mock_aws

from cloudspartanx.checker import check_folders, write_report_json
from cloudspartanx.demo import run_demo
from cloudspartanx.fake_aws import simulated_deploy
from cloudspartanx.fixer import PASS, run_fix_loop
from cloudspartanx.history import DEFAULT_HISTORY_PATH
from cloudspartanx.propose import propose_fix
from cloudspartanx.scan import format_scan_plain, match_findings, scan_aws
from cloudspartanx.state_map import load_state_map
from cloudspartanx.verify import verify_fix


def _cmd_check(args: argparse.Namespace) -> int:
    try:
        report = check_folders(Path(args.old), Path(args.new))
        if args.json:
            write_report_json(report, Path(args.json))
        print(report.format_plain())
        return report.exit_code
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def _cmd_scan(args: argparse.Namespace) -> int:
    if not args.fake:
        print("Error: real AWS is not supported yet", file=sys.stderr)
        return 3
    try:
        code_dir = Path(args.code)
        with mock_aws():
            deployed = simulated_deploy(code_dir)
            scan = scan_aws(deployed.session)
            state_path = Path(args.state) if args.state else deployed.state_path
            smap = load_state_map(state_path)
            matched, warnings = match_findings(
                scan, smap, code_dir, inline_rule_groups=deployed.inline_rule_groups
            )
        if args.json:
            Path(args.json).write_text(
                json.dumps(
                    {
                        "findings": [m.to_dict() for m in matched],
                        "warnings": warnings,
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
        print("Simulated deploy completed (fake AWS via moto).")
        print(format_scan_plain(matched, warnings))
        return 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def _cmd_fix(args: argparse.Namespace) -> int:
    if args.fake is False:
        print("Error: real AWS is not supported yet", file=sys.stderr)
        return 3
    try:
        mirror = Path(args.mirror) if args.mirror else None
        result = run_fix_loop(
            Path(args.code),
            args.address,
            model_spec=args.model,
            mirror_dir=mirror,
        )
        print(result.format_plain())
        return 0 if result.outcome == PASS else 1
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def _cmd_propose(args: argparse.Namespace) -> int:
    try:
        old_dir = Path(args.old)
        new_dir = Path(args.new)
        from cloudspartanx.fixer import FixResult

        # Re-verify directly via propose_fix; FixResult carries the target SG and metadata.
        dummy_fix = FixResult(
            outcome=PASS,
            model=args.model,
            model_notice="scripted model, not a real AI" if args.model == "scripted" else "",
            target_sg_address=args.sg,
            allowed_scope=(args.sg,),
        )
        out_dir = Path(args.output) if args.output else Path(".cloudspartanx") / "proposal"
        proposal = propose_fix(
            old_dir,
            new_dir,
            dummy_fix,
            problem_summary=args.summary or f"Open SSH finding on {args.sg}",
            output_dir=out_dir,
            github=bool(args.github),
            repo_root=Path(args.repo_root) if args.repo_root else Path.cwd(),
            target_subdir=args.target_subdir,
            is_demo=not args.non_demo,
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
    if not args.fake:
        print("Error: real AWS is not supported yet", file=sys.stderr)
        return 3
    try:
        code_dir = Path(args.code)
        with mock_aws():
            deployed = simulated_deploy(code_dir)
            state_path = Path(args.state) if args.state else deployed.state_path
            result = verify_fix(deployed.session, state_path, args.sg)
        print(result.format_plain())
        return 0 if result.trusted else 1
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def _cmd_demo(args: argparse.Namespace) -> int:
    try:
        mirror = Path(args.mirror) if args.mirror else None
        hist = Path(args.history) if args.history else DEFAULT_HISTORY_PATH
        result = run_demo(mirror_dir=mirror, history_path=hist)
        for line in result.output_lines:
            print(line)
        return 0 if result.verify_result.trusted else 1
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cloudspartanx",
        description="Find AWS security problems, propose Terraform fixes, and prove them safe.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Compare two Terraform folders (Pass/Block/Not checked)")
    p_check.add_argument("--old", required=True, help="Path to the old (baseline) Terraform folder")
    p_check.add_argument(
        "--new", required=True, help="Path to the new (candidate) Terraform folder"
    )
    p_check.add_argument("--json", help="Optional path to write the JSON report")
    p_check.set_defaults(func=_cmd_check)

    p_scan = sub.add_parser("scan", help="Scan fake AWS and match findings to Terraform code")
    p_scan.add_argument("--code", required=True, help="Path to the Terraform code folder")
    p_scan.add_argument("--fake", action="store_true", help="Use in-process simulated AWS (moto)")
    p_scan.add_argument("--state", help="Optional path to a Terraform state file")
    p_scan.add_argument("--json", help="Optional path to write the JSON findings")
    p_scan.set_defaults(func=_cmd_scan)

    p_fix = sub.add_parser("fix", help="Run the AI fixer loop (max 3 tries)")
    p_fix.add_argument("--code", required=True, help="Path to the Terraform code folder")
    p_fix.add_argument("--address", required=True, help="Matched Terraform resource address")
    p_fix.add_argument(
        "--model", default="scripted", help="scripted, ollama:<model>, or gemini:<model>"
    )
    p_fix.add_argument("--mirror", help="Path to hashicorp/aws 6.53.0 provider mirror")
    p_fix.add_argument("--fake", action="store_true", default=True, help="Simulated mode (Phase 1)")
    p_fix.set_defaults(func=_cmd_fix)

    p_prop = sub.add_parser("propose", help="Re-verify a fix and prepare a pull request")
    p_prop.add_argument("--old", required=True, help="Original Terraform folder")
    p_prop.add_argument("--new", required=True, help="Fixed Terraform folder")
    p_prop.add_argument("--sg", required=True, help="Target aws_security_group address")
    p_prop.add_argument("--model", default="scripted", help="Model name recorded in PR text")
    p_prop.add_argument("--summary", help="Plain-word summary of what was wrong")
    p_prop.add_argument("--output", help="Directory for --dry-run diff and PR text")
    p_prop.add_argument("--dry-run", action="store_true", default=True, help="Write diff/text only")
    p_prop.add_argument("--github", action="store_true", help="Open a GitHub pull request using gh")
    p_prop.add_argument("--repo-root", help="Repository root for --github")
    p_prop.add_argument("--target-subdir", help="Subdirectory inside repo for --github")
    p_prop.add_argument("--non-demo", action="store_true", help="Target main instead of demo-live")
    p_prop.set_defaults(func=_cmd_propose)

    p_ver = sub.add_parser("verify", help="Second scan after deploy to mark a fix trusted")
    p_ver.add_argument("--code", required=True, help="Deployed Terraform folder")
    p_ver.add_argument("--sg", required=True, help="Target aws_security_group address")
    p_ver.add_argument("--fake", action="store_true", help="Use in-process simulated AWS (moto)")
    p_ver.add_argument("--state", help="Optional path to a Terraform state file")
    p_ver.set_defaults(func=_cmd_verify)

    p_demo = sub.add_parser("demo", help="Run the full Phase 1 loop on a copy of demo/terraform")
    p_demo.add_argument("--mirror", help="Path to hashicorp/aws 6.53.0 provider mirror")
    p_demo.add_argument("--history", help="Path to history.jsonl")
    p_demo.set_defaults(func=_cmd_demo)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
