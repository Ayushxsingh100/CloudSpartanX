# Phase 11 report: preparing an own small model

**Status: preparation DONE. Training and all model results NOT RUN.**

| Part | Status | Where |
|---|---|---|
| Sentences for training and test | DONE | `tools/dataset/sentences.py`, `make_dataset.py`, `evals/guard_reader/` |
| Honest split with a check | DONE | `check_split` in `make_dataset.py` |
| Marks before results | DONE | `evals/PASS_MARKS.md` |
| Scoring without a model | DONE | `tools/dataset/score.py` |
| Collecting answers from a model | DONE, tried only with recorded answers | `tools/dataset/answer.py` |
| Training script and notebook | Written, tried only with a tiny random model | `tools/dataset/train_qlora.py`, `train_qlora.ipynb` |
| Training, scores, speed | NOT RUN | `docs/MODEL_CARD.md` |

This replaces the first version of the night run. That version used the same six sentence forms for training and test, knew 5 of the 13 kinds of rule, and its training script held only settings.

## Found and repaired on the way

- "Server names must start with team-a-." took the full stop at the end as a part of the name. The rule then flagged every server.
- The check of model answers refused right answers for databases by name ("hide MySQL from the world") and for "a week" of backups. It accepts them now, and still refuses values that are not in the sentence.

## How to do the training later

1. `python tools/dataset/make_dataset.py --out .local/ds`
2. Follow the notebook `tools/dataset/train_qlora.ipynb` on a free GPU service.
3. `python tools/dataset/answer.py --model ollama:csx-rules --out .local/answers-csx.jsonl`, and the same with the current and a larger model.
4. `python tools/dataset/score.py --answers .local/answers-csx.jsonl`, and compare with the marks.
