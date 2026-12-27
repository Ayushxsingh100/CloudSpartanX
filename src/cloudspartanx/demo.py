"""End-to-end CloudSpartanX demo running the full 7-step loop on a temporary copy."""

from __future__ import annotations

import shutil
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from moto import mock_aws

from cloudspartanx.export import build_export, write_export
from cloudspartanx.fake_aws import simulated_deploy
from cloudspartanx.fixer import PASS, FixResult, TerraformValidateFn, run_fix_loop
from cloudspartanx.history import append_event
from cloudspartanx.propose import ProposalResult, propose_fix
from cloudspartanx.scan import format_scan_plain, match_findings, scan_aws
from cloudspartanx.state_map import load_state_map
from cloudspartanx.verify import VerifyResult, verify_fix


@dataclass
class DemoResult:
    fix_result: FixResult
    proposal: ProposalResult
    verify_result: VerifyResult
    history_path: Path
    output_lines: list[str]
    changed_files: tuple[str, ...] = ()


def _default_demo_dir(*, modules: bool = False) -> Path:
    name = "terraform-modules" if modules else "terraform"
    return Path(__file__).resolve().parents[2] / "demo" / name


def run_demo(
    *,
    demo_dir: Path | None = None,
    modules: bool = False,
    terraform_validate: TerraformValidateFn | None = None,
    mirror_dir: Path | None = None,
    history_path: Path | None = None,
    simulate_deploy_after_merge: bool = True,
    export_path: Path | None = None,
) -> DemoResult:
    """Run the full loop in one process on a temporary copy of demo/terraform(-modules)."""
    source_dir = Path(demo_dir) if demo_dir else _default_demo_dir(modules=modules)
    out: list[str] = []

    def say(line: str) -> None:
        out.append(line)

    with tempfile.TemporaryDirectory(prefix="cloudspartanx-demo-") as tmp:
        work = Path(tmp)
        code_copy = work / "code"
        shutil.copytree(source_dir, code_copy)
        hist = Path(history_path) if history_path else work / "history.jsonl"

        label = "demo/terraform-modules" if modules else "demo/terraform"
        say(f"=== CloudSpartanX Phase {'2 (Modules)' if modules else '1'} Demo ===")
        say("Note: simulated deploy (fake AWS via moto) and scripted model, not a real AI.")

        # Step 1-3: simulated deploy, scan, match
        with mock_aws():
            say(f"\n1. Simulated deploy of {label}...")
            deployed = simulated_deploy(code_copy, state_dir=work / "state1")
            say(f"   Deployed {len(deployed.resource_ids)} resources (region: {deployed.region}).")

            say("\n2. Scanning fake AWS (read-only Describe calls)...")
            scan1 = scan_aws(deployed.session)
            say(f"   Found {len(scan1.findings)} finding(s).")

            say("\n3. Matching findings to Terraform code via state IDs only...")
            smap1 = load_state_map(deployed.state_path)
            matched1, warnings1 = match_findings(scan1, smap1, code_copy)
            say(format_scan_plain(matched1, warnings1))
            if not matched1 or not matched1[0].auto_fix_allowed:
                raise RuntimeError("expected one matched finding eligible for auto-fix")
            target = matched1[0]
            append_event(
                "finding_matched",
                {
                    "finding_type": target.finding.finding_type,
                    "severity": target.finding.severity,
                    "address": target.address,
                    "file": target.file,
                    "line": target.line,
                },
                path=hist,
            )

        # Step 4-5: single unified fixer path (handles root, modules, and newer rule types)
        say("\n4. Running fixer loop (max 3 tries; scripted model, not a real AI)...")
        fix_result = run_fix_loop(
            code_copy,
            target.address,
            model_spec="scripted",
            terraform_validate=terraform_validate,
            mirror_dir=mirror_dir,
            work_root=work / "fix",
        )
        for t in fix_result.tries:
            say(f"   Try {t.attempt}: {t.result} — {t.reason}")
            append_event(
                "fix_attempt",
                {
                    "attempt": t.attempt,
                    "model": t.model,
                    "prompt_version": t.prompt_version,
                    "result": t.result,
                    "reason": t.reason,
                },
                path=hist,
            )
        if fix_result.outcome != PASS or fix_result.winning_dir is None:
            raise RuntimeError(f"demo fixer did not pass: {fix_result.format_plain()}")
        if fix_result.changed_files:
            say(
                f"   Wrote fix back to {', '.join(fix_result.changed_files)} "
                f"(affects {fix_result.affected_instances} module instance(s))."
            )

        # Step 6: pull request text (dry-run, re-checking exact files)
        say("\n5. Preparing pull request (dry-run, re-checking exact files)...")
        proposal = propose_fix(
            code_copy,
            fix_result.winning_dir,
            fix_result,
            problem_summary=target.finding.description,
            output_dir=work / "pr",
            github=False,
            is_demo=True,
        )
        say(f"   Title: {proposal.title}")
        say("   --- Pull Request Text ---")
        for ln in proposal.body.strip().splitlines():
            say(f"   {ln}")
        say("   --- End Pull Request Text ---")
        append_event("proposal_prepared", {"title": proposal.title}, path=hist)

        # Step 7: simulated merge + deploy + second scan
        deploy_source = fix_result.winning_dir if simulate_deploy_after_merge else code_copy
        if simulate_deploy_after_merge:
            say("\n6. Simulated merge and deploy of fixed code...")
        else:
            say("\n6. Simulated deploy skipped (old code remains deployed)...")

        with mock_aws():
            deployed2 = simulated_deploy(deploy_source, state_dir=work / "state2")
            say("\n7. Second AWS scan to verify fix...")
            verify_result = verify_fix(
                deployed2.session, deployed2.state_path, fix_result.target_sg_address
            )
            say(verify_result.format_plain())
            scan_event = append_event(
                "second_scan",
                {
                    "trusted": verify_result.trusted,
                    "target_sg_address": verify_result.target_sg_address,
                    "reasons": verify_result.reasons,
                },
                path=hist,
            )

        if export_path is not None:
            write_export(
                build_export(
                    fix_result=fix_result,
                    address=target.address,
                    report=fix_result.winning_report,
                    diff_text=proposal.diff,
                    second_scan=scan_event,
                    created_at=datetime.now(UTC).isoformat(timespec="seconds"),
                    finding={
                        "type": target.finding.finding_type,
                        "severity": target.finding.severity,
                        "file": target.file,
                        "line": target.line,
                        "description": target.finding.description,
                    },
                ),
                export_path,
            )

        return DemoResult(
            fix_result=fix_result,
            proposal=proposal,
            verify_result=verify_result,
            history_path=hist,
            output_lines=out,
            changed_files=fix_result.changed_files,
        )
