"""End-to-end CloudSpartanX demo running the full 7-step loop on a temporary copy."""

from __future__ import annotations

import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path

from moto import mock_aws

from cloudspartanx.expand import expand_folder
from cloudspartanx.fake_aws import simulated_deploy
from cloudspartanx.fixer import (
    PASS,
    FixResult,
    TerraformValidateFn,
    _scripted_demo_replies,
    run_fix_loop,
)
from cloudspartanx.history import append_event
from cloudspartanx.propose import ProposalResult, propose_fix
from cloudspartanx.scan import format_scan_plain, match_findings, scan_aws
from cloudspartanx.state_map import load_state_map
from cloudspartanx.verify import VerifyResult, verify_fix
from cloudspartanx.writeback import apply_patch_to_source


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

        # Step 4-5: AI fixer with 3 tries
        expanded = expand_folder(code_copy, out_dir=work / "expanded")
        if expanded.has_transforms:
            plain_target = next(
                (
                    p
                    for p, info in expanded.address_map.items()
                    if info.real_address == target.address
                ),
                target.address,
            )
            plain_sg = "aws_security_group.sec__app"
            fix_input_dir = expanded.effective_dir
            replies = _scripted_demo_replies(plain_sg)
        else:
            plain_target = target.address
            plain_sg = "aws_security_group.app"
            fix_input_dir = code_copy
            replies = None

        say("\n4. Running fixer loop (max 3 tries; scripted model, not a real AI)...")
        fix_result = run_fix_loop(
            fix_input_dir,
            plain_target,
            model_spec="scripted",
            scripted_replies=replies,
            terraform_validate=terraform_validate,
            mirror_dir=mirror_dir,
            work_root=work / "fix",
        )
        for t in fix_result.tries:
            say(f"   Try {t.attempt}: {t.result} — {expanded.replace_addresses_in_text(t.reason)}")
            append_event(
                "fix_attempt",
                {
                    "attempt": t.attempt,
                    "model": t.model,
                    "prompt_version": t.prompt_version,
                    "result": t.result,
                    "reason": expanded.replace_addresses_in_text(t.reason),
                },
                path=hist,
            )
        if fix_result.outcome != PASS or fix_result.winning_dir is None:
            raise RuntimeError(f"demo fixer did not pass: {fix_result.format_plain()}")

        changed_files: tuple[str, ...] = ()
        if expanded.has_transforms:
            wb = apply_patch_to_source(
                code_copy,
                work / "fixed_source",
                expanded,
                fix_result.winning_patch,
                [
                    "aws_security_group.sec__app",
                    "aws_security_group_rule.sec__app_ssh_public",
                ],
            )
            fixed_source_dir = wb.dst_dir
            changed_files = wb.changed_files
            say(
                f"   Wrote fix back to {', '.join(changed_files)} "
                f"(affects {wb.affected_instances} module instance(s))."
            )
            real_sg_addr = expanded.real_address(plain_sg)
            fix_for_proposal = FixResult(
                outcome=fix_result.outcome,
                model=fix_result.model,
                model_notice=fix_result.model_notice,
                target_sg_address=real_sg_addr,
                allowed_scope=tuple(expanded.real_address(a) for a in fix_result.allowed_scope),
                tries=fix_result.tries,
                winning_dir=fixed_source_dir,
                winning_patch=fix_result.winning_patch,
            )
        else:
            fixed_source_dir = fix_result.winning_dir
            real_sg_addr = fix_result.target_sg_address
            fix_for_proposal = fix_result

        # Step 6: pull request text (dry-run, re-checking the real source files)
        say("\n5. Preparing pull request (dry-run, re-checking exact files)...")
        proposal = propose_fix(
            code_copy,
            fixed_source_dir,
            fix_for_proposal,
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
        deploy_source = fixed_source_dir if simulate_deploy_after_merge else code_copy
        if simulate_deploy_after_merge:
            say("\n6. Simulated merge and deploy of fixed code...")
        else:
            say("\n6. Simulated deploy skipped (old code remains deployed)...")

        with mock_aws():
            deployed2 = simulated_deploy(deploy_source, state_dir=work / "state2")
            say("\n7. Second AWS scan to verify fix...")
            verify_result = verify_fix(deployed2.session, deployed2.state_path, real_sg_addr)
            say(verify_result.format_plain())
            append_event(
                "second_scan",
                {
                    "trusted": verify_result.trusted,
                    "target_sg_address": verify_result.target_sg_address,
                    "reasons": verify_result.reasons,
                },
                path=hist,
            )

        return DemoResult(
            fix_result=fix_for_proposal,
            proposal=proposal,
            verify_result=verify_result,
            history_path=hist,
            output_lines=out,
            changed_files=changed_files,
        )
