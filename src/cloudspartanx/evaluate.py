"""AI tests: run the fixer with a real model on small cases, with and without parts of it.

Arms:
  no_notes   the fixer without the documentation notes
  notes      the same with the notes (RAG)
  no_reason  without notes and without telling the model why a try failed; runs only on the
             cases where the first ``no_notes`` try did not pass

A model outage or rate limit is not a wrong answer. Such a run is left out and can be repeated:
finished runs are kept in the result file and skipped next time.
"""

from __future__ import annotations

import json
import shutil
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final

from core.domain.redaction import Redactor
from core.terraform_model.normalization import normalize_directory
from core.terraform_model.security_rules import index_rules
from llm.adapter.provider import LLMProvider, ProviderCall, ProviderError, ProviderReply
from llm.schemas.records import FailureClass

from cloudspartanx.checker import PASS
from cloudspartanx.expand import expand_folder
from cloudspartanx.fixer import (
    _NOW,
    FIXER_PROMPT_VERSION,
    TerraformValidateFn,
    run_fix_loop,
)

ARMS: Final = {
    "no_notes": {"rag": False, "tell_reason": True},
    "notes": {"rag": True, "tell_reason": True},
    "no_reason": {"rag": False, "tell_reason": False},
}
_OUTAGES: Final = frozenset(
    {
        FailureClass.RATE_LIMIT,
        FailureClass.TIMEOUT,
        FailureClass.TRANSIENT_ERROR,
        FailureClass.UNSUPPORTED,
    }
)


class ModelOutageError(Exception):
    """The model could not answer, so this run says nothing about its quality."""


class _WatchedProvider:
    """Passes calls on, waits between them, and remembers an outage."""

    def __init__(self, inner: LLMProvider, pause: float) -> None:
        self.inner = inner
        self.name = inner.name
        self.pause = pause
        self.outage = ""
        self.answers: list[str] = []

    def generate(self, call: ProviderCall) -> ProviderReply:
        if self.outage:
            raise ProviderError(FailureClass.TRANSIENT_ERROR, "skipped after an outage")
        time.sleep(self.pause)
        try:
            reply = self.inner.generate(call)
            self.answers.append(str(Redactor().redact(reply.text).payload)[:4000])
            return reply
        except ProviderError as exc:
            if exc.failure_class in _OUTAGES:
                self.outage = str(exc)
            raise


def load_cases(path: Path) -> list[dict[str, Any]]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_case(case: dict[str, Any], repo_root: Path, dst: Path) -> Path:
    """Copy the base folder of a case to ``dst`` and apply its edits to main.tf."""
    shutil.copytree(Path(repo_root) / case["base"], dst)
    main_tf = dst / "main.tf"
    text = main_tf.read_text(encoding="utf-8")
    for old, new in case["edits"]:
        if text.count(old) != 1:
            raise ValueError(f"case {case['id']}: an edit does not match exactly once")
        text = text.replace(old, new)
    main_tf.write_text(text, encoding="utf-8", newline="\n")
    return dst


def _open_ports(folder: Path, group: str) -> set[int]:
    """Single ingress ports of ``group`` that some source may still reach."""
    expanded = expand_folder(folder)
    resources = normalize_directory(expanded.effective_dir, now=_NOW).resources or ()
    ports: set[int] = set()
    for address, rules in index_rules(resources).items():
        if expanded.real_address(address) == group:
            ports |= {r.from_port for r in rules.ingress if r.from_port == r.to_port}
    return ports


def run_case(
    case: dict[str, Any],
    arm: str,
    *,
    repo_root: Path,
    model_spec: str,
    provider: LLMProvider,
    terraform_validate: TerraformValidateFn,
    pause: float = 0.0,
) -> dict[str, Any]:
    """Run one case once. Raises ModelOutageError when the model was not available."""
    watched = _WatchedProvider(provider, pause)
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="cloudspartanx-eval-") as tmp:
        code = write_case(case, repo_root, Path(tmp) / "code")
        result = run_fix_loop(
            code,
            case["address"],
            model_spec=model_spec,
            provider=watched,
            terraform_validate=terraform_validate,
            work_root=Path(tmp) / "work",
            **ARMS[arm],
        )
        if watched.outage:
            raise ModelOutageError(watched.outage)
        passed = result.outcome == PASS and result.winning_dir is not None
        kept = passed and set(case["keep_ports"]) <= _open_ports(
            result.winning_dir / result.code_subdir, result.target_sg_address
        )
    return {
        "case": case["id"],
        "arm": arm,
        "passed": passed,
        "passed_on_try": len(result.tries) if passed else None,
        "valid_first_patch": bool(result.tries) and result.tries[0].result != "REFUSED",
        "kept_other_access": kept if passed and case["keep_ports"] else None,
        "tries": [
            {"result": t.result, "reason": t.reason[:300], "documents": list(t.documents)}
            for t in result.tries
        ],
        "answers": watched.answers,  # what the model wrote, so a failed run can be understood
        "seconds": round(time.monotonic() - started, 1),
    }


def _score(run: dict[str, Any]) -> tuple[int, int]:
    """Good fixes first, then fewer tries. A fix that removed wanted access is not good."""
    good = run["passed"] and run["kept_other_access"] is not False
    return (1, -int(run["passed_on_try"])) if good else (0, 0)


def summarize(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Count each arm and compare arms only on the cases that both finished."""
    by_arm = {arm: {r["case"]: r for r in runs if r["arm"] == arm} for arm in ARMS}
    out: dict[str, Any] = {"arms": {}}
    for arm, found in by_arm.items():
        rows = list(found.values())
        out["arms"][arm] = {
            "runs": len(rows),
            "valid_first_patch": sum(r["valid_first_patch"] for r in rows),
            "passed": sum(r["passed"] for r in rows),
            "passed_on_first_try": sum(r["passed_on_try"] == 1 for r in rows),
            "good_fixes": sum(_score(r)[0] for r in rows),
            "removed_wanted_access": sum(r["kept_other_access"] is False for r in rows),
        }

    def better(first: str, second: str) -> dict[str, Any]:
        cases = sorted(set(by_arm[first]) & set(by_arm[second]))
        totals = [
            tuple(sum(v) for v in zip(*(_score(by_arm[a][c]) for c in cases), strict=True))
            for a in (first, second)
        ]
        return {
            "cases": len(cases),
            first: list(totals[0]) if cases else [0, 0],
            second: list(totals[1]) if cases else [0, 0],
            "helps": bool(cases) and totals[0] > totals[1],
        }

    out["notes_against_no_notes"] = better("notes", "no_notes")
    out["reason_against_no_reason"] = better("no_notes", "no_reason")
    return out


def run_eval(
    cases: list[dict[str, Any]],
    out_file: Path,
    *,
    repo_root: Path,
    model_spec: str,
    make: Callable[[], LLMProvider],
    terraform_validate: TerraformValidateFn,
    pause: float = 0.0,
    say: Callable[[str], None] = print,
) -> dict[str, Any]:
    """Run every missing case and arm, saving after each one."""
    target = Path(out_file)
    doc: dict[str, Any] = {
        "model": model_spec,
        "prompt_version": FIXER_PROMPT_VERSION,
        "runs": [],
    }
    if target.is_file():
        doc = json.loads(target.read_text(encoding="utf-8"))
        if doc["model"] != model_spec:
            raise ValueError(f"{target} belongs to model {doc['model']}")
        if doc.get("prompt_version") != FIXER_PROMPT_VERSION:
            raise ValueError(f"{target} was made with an older prompt; use another --out file")
    done = {(r["case"], r["arm"]): r for r in doc["runs"]}
    target.parent.mkdir(parents=True, exist_ok=True)
    complete = True
    for arm in ARMS:
        for case in cases:
            key = (case["id"], arm)
            if key in done:
                continue
            if arm == "no_reason":
                base = done.get((case["id"], "no_notes"))
                if base is None or base["passed_on_try"] == 1:
                    continue
            try:
                run = run_case(
                    case,
                    arm,
                    repo_root=repo_root,
                    model_spec=model_spec,
                    provider=make(),
                    terraform_validate=terraform_validate,
                    pause=pause,
                )
            except ModelOutageError as exc:
                complete = False
                say(f"{arm:10} {case['id']:28} model not available: {exc}")
                break
            done[key] = run
            doc["runs"] = list(done.values())
            doc["summary"] = summarize(doc["runs"])
            doc["complete"] = False
            target.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8", newline="\n")
            say(
                f"{arm:10} {case['id']:28} {'PASS' if run['passed'] else 'no fix':7}"
                f"tries={len(run['tries'])} {run['seconds']}s"
            )
    doc["summary"] = summarize(doc["runs"])
    doc["complete"] = complete
    target.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8", newline="\n")
    return doc
