# Phase 11 Report: Own Small Model Preparation (No Training)

**Branch:** `feature/phase-11` (base: `feature/phase-13` at `11533fe`, PR #13)
**Status:** DONE for preparation (training, model weights, and model scores are **NOT RUN** by design).

## What works

- **11A–B (`tools/dataset/make_dataset.py`):** deterministic synthetic dataset (`seed=20261228`) with honest grouped split across train/val/test, zero cross-split text overlap, `>= 200` test rules, `>= 40` refused/question cases. Every accepted example passes Phase 9 validation/verification.
- **11C (`evals/PASS_MARKS.md`):** evaluation pass marks kept before any model run.
- **11D (`tools/dataset/score.py`):** model-free scorer penalizing `false_accept` 5× worse than safe refusal; verified on all-right, all-refused, all-wrong, and broken prediction sets.
- **11E (`tools/dataset/train_qlora.py`):** prepared QLoRA config script (not run; base model licence flagged for checking first).
- **11F (`docs/DATA_CARD.md`, `docs/MODEL_CARD.md`):** honest data & model cards with empty score slots.
