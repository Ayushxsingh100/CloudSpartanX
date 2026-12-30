# Model card: small guard rule reader

- **Status: NOT TRAINED, NOT RUN, OFF IN THE PRODUCT.**
- **Job:** read a sentence that the program did not understand, and choose one of 13 kinds of rule or a question. It never writes a policy, never sees a resource and never changes anything. The program checks its answer, builds the rule and proves it.
- **Base model:** `Qwen/Qwen2.5-1.5B-Instruct`. Its [model page](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct) says Apache 2.0 (read on 29 December 2026 from a stored copy of October 2026). Look at the page again before you train or share. The larger `Qwen2.5-3B-Instruct` from the earlier plan has the licence `qwen-research`, so it was replaced.
- **Training:** QLoRA with `tools/dataset/train_qlora.py` or the notebook next to it, seed `20261229`, exact package versions in `tools/dataset/requirements-train.txt`.

## Results

| What | Result |
|---|---|
| Program without a model | 102 of 306 points, 0 wrong rules (measured) |
| Current model `phi4-mini:3.8b` | NOT RUN |
| A larger model | NOT RUN |
| This model | NOT RUN |
| Answer time | NOT RUN |
| Training time, final loss, base model commit | NOT RUN |

## What was checked

The training script was tried on a normal processor with a tiny model of random numbers: a few steps, a stop, going on from the saved step, and the export folder. This shows that the program parts fit together. It says nothing about quality. Not checked: a real GPU, the real base model, Google Colab and the import into Ollama.

## Rules for use

It is used only when it passes every mark in `evals/PASS_MARKS.md`. Then somebody can choose it with `cloudspartanx guard explain "..." --model ollama:csx-rules`. It is never the default by itself.
