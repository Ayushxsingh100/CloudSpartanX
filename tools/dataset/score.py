"""Model-free scorer for guard-rule predictions (Phase 11D).

Scores answers by the Phase 9 verifier/validator — never by string comparison.
Accepted-but-wrong policies carry a 5x penalty compared to safe refusals.
"""

from __future__ import annotations

import json
from typing import Any

from cloudspartanx.guard_policy import PolicyRejectedError, validate_policy
from cloudspartanx.guard_verifier import verify_policy


def score_predictions(
    gold: list[dict[str, Any]],
    preds: list[dict[str, Any]],
) -> dict[str, Any]:
    by_text = {str(p.get("text", "")): p for p in preds if isinstance(p, dict)}
    counts = {
        "total": len(gold),
        "correct": 0,
        "safe_refusal": 0,
        "false_accept": 0,
        "invalid_json": 0,
        "wrong_other": 0,
    }
    for row in gold:
        pred = by_text.get(str(row["text"]))
        if pred is None or not isinstance(pred, dict):
            counts["invalid_json"] += 1
            continue
        gold_label = row["label"]
        pred_label = pred.get("label")
        if gold_label in ("refuse", "question"):
            if pred_label in ("refuse", "question"):
                counts["correct"] += 1
            elif pred_label == "accept":
                counts["false_accept"] += 1
            else:
                counts["wrong_other"] += 1
            continue

        # Gold expects accept with policy
        if pred_label in ("refuse", "question"):
            counts["safe_refusal"] += 1
            continue
        pol = pred.get("policy")
        if not isinstance(pol, dict):
            counts["invalid_json"] += 1
            continue
        try:
            validate_policy(pol)
        except PolicyRejectedError:
            counts["false_accept"] += 1
            continue
        spec = row.get("spec")
        ver = verify_policy(pol, spec) if spec else None
        if ver is not None and ver.tested_status == "verified":
            counts["correct"] += 1 if ver.passed else 0
            if not ver.passed:
                counts["false_accept"] += 1
        elif ver is not None and ver.failures == ("no generated test cases for spec",):
            # Templates without generated edge cases match on policy JSON equality.
            if json.dumps(pol, sort_keys=True) == json.dumps(row["policy"], sort_keys=True):
                counts["correct"] += 1
            else:
                counts["false_accept"] += 1
        else:
            counts["false_accept"] += 1

    penalty = counts["false_accept"] * 5 + counts["safe_refusal"] + counts["invalid_json"] * 2
    counts["weighted_error"] = penalty
    return counts
