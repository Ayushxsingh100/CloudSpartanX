"""Train a small open model to read guard rules (QLoRA), on a computer with an NVIDIA GPU.

STATUS: NOT RUN with a real model. See docs/MODEL_CARD.md. The notebook ``train_qlora.ipynb`` does
the same steps on a free GPU service. The script needs only the packages of
``requirements-train.txt`` and the two files from ``make_dataset.py --out``.

    python train_qlora.py check  --data ds                  # reads the data, needs no GPU
    python train_qlora.py train  --data ds --out run1       # start again to continue after a stop
    python train_qlora.py export --out run1                 # one folder that Ollama can import
"""

from __future__ import annotations

import argparse
import hashlib
import json
from importlib.metadata import version
from pathlib import Path
from typing import Any, Final

# Apache 2.0 on its model page. The 3B model of the same family is not: "qwen-research".
BASE_MODEL: Final = "Qwen/Qwen2.5-1.5B-Instruct"
SEED: Final = 20261229
MAX_TOKENS: Final = 1024
PACKAGES: Final = (
    "torch",
    "transformers",
    "trl",
    "peft",
    "bitsandbytes",
    "datasets",
    "accelerate",
)
# The chat form of the Qwen2.5 models, written out so that Ollama does not have to guess it.
MODELFILE: Final = '''FROM .
TEMPLATE """{{- range .Messages }}<|im_start|>{{ .Role }}
{{ .Content }}<|im_end|>
{{ end }}<|im_start|>assistant
"""
PARAMETER stop "<|im_end|>"
PARAMETER temperature 0
'''


def load_chat(path: Path) -> list[dict[str, Any]]:
    """Read one data file and check its form."""
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]
    for number, row in enumerate(rows, 1):
        roles = [m["role"] for m in row["prompt"]] + [m["role"] for m in row["completion"]]
        if set(row) != {"prompt", "completion"} or roles != ["system", "user", "assistant"]:
            raise ValueError(f"{path.name}, line {number}: not a training example")
        json.loads(row["completion"][0]["content"])
    if not rows:
        raise ValueError(f"{path.name} is empty")
    return rows


def load_data(folder: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, str]]:
    """The training part, the control part and their hashes."""
    parts, hashes = [], {}
    for name in ("train_chat.jsonl", "val_chat.jsonl"):
        parts.append(load_chat(folder / name))
        lines = "\n".join(json.dumps(r, sort_keys=True) for r in parts[-1])
        hashes[name] = hashlib.sha256(lines.encode()).hexdigest()
    return parts[0], parts[1], hashes


def train(args: argparse.Namespace) -> None:
    import torch
    from datasets import Dataset
    from peft import LoraConfig
    from transformers import AutoTokenizer, BitsAndBytesConfig
    from transformers.trainer_utils import get_last_checkpoint
    from trl import SFTConfig, SFTTrainer

    gpu = torch.cuda.is_available()
    if not gpu and not args.allow_cpu:
        raise SystemExit("No NVIDIA GPU found. Choose a GPU in the settings of the notebook.")
    train_rows, val_rows, hashes = load_data(Path(args.data))
    tokenizer = AutoTokenizer.from_pretrained(args.model, revision=args.revision)
    texts = [
        tokenizer.apply_chat_template(r["prompt"] + r["completion"], tokenize=False)
        for r in train_rows + val_rows
    ]
    longest = max(len(tokenizer(text)["input_ids"]) for text in texts)
    if longest > MAX_TOKENS:
        # A longer example would lose its end, and the end is the answer.
        raise SystemExit(f"An example has {longest} tokens, more than {MAX_TOKENS}.")

    # The free T4 GPU has no real bf16, so it uses fp16.
    bf16 = gpu and torch.cuda.is_bf16_supported(including_emulation=False)
    kind = torch.bfloat16 if bf16 or not gpu else torch.float16
    out = Path(args.out)
    config = SFTConfig(
        output_dir=str(out / "steps"),
        num_train_epochs=args.epochs,
        max_steps=args.max_steps,
        per_device_train_batch_size=4,
        per_device_eval_batch_size=4,
        gradient_accumulation_steps=4,
        learning_rate=2e-4,
        max_length=MAX_TOKENS,
        bf16=bf16,
        fp16=gpu and not bf16,
        use_cpu=not gpu,
        logging_steps=10,
        eval_strategy="steps",
        eval_steps=args.save_steps,
        save_steps=args.save_steps,
        save_total_limit=2,
        seed=SEED,
        data_seed=SEED,
        report_to="none",
        model_init_kwargs={"revision": args.revision, "dtype": kind},
    )
    trainer = SFTTrainer(
        model=args.model,
        args=config,
        train_dataset=Dataset.from_list(train_rows),
        eval_dataset=Dataset.from_list(val_rows),
        processing_class=tokenizer,
        quantization_config=BitsAndBytesConfig(
            load_in_4bit=True,
            bnb_4bit_quant_type="nf4",
            bnb_4bit_compute_dtype=kind,
            bnb_4bit_use_double_quant=True,
        ),
        peft_config=LoraConfig(
            r=16,
            lora_alpha=32,
            lora_dropout=0.05,
            bias="none",
            task_type="CAUSAL_LM",
            target_modules="all-linear",
        ),
    )
    steps = out / "steps"
    last = get_last_checkpoint(str(steps)) if steps.is_dir() else None
    print(f"Continue from {last}" if last else "Start from the beginning")
    trainer.train(resume_from_checkpoint=last)
    trainer.save_model(str(out / "adapter"))
    tokenizer.save_pretrained(str(out / "adapter"))
    facts = {
        "base_model": args.model,
        "base_model_commit": getattr(trainer.model.config, "_commit_hash", None),
        "seed": SEED,
        "data": hashes,
        "longest_example_tokens": longest,
        "packages": {name: version(name) for name in PACKAGES},
        "gpu": torch.cuda.get_device_name() if gpu else None,
        "log": trainer.state.log_history,
    }
    (out / "run.json").write_text(json.dumps(facts, indent=2) + "\n", encoding="utf-8")
    print(f"Saved {out / 'adapter'} and {out / 'run.json'}")


def export(args: argparse.Namespace) -> None:
    """Put the trained part into the base model and write a folder for Ollama."""
    import torch
    from peft import PeftModel
    from transformers import AutoModelForCausalLM, AutoTokenizer

    out = Path(args.out)
    facts = json.loads((out / "run.json").read_text(encoding="utf-8"))
    base = AutoModelForCausalLM.from_pretrained(
        facts["base_model"], revision=facts["base_model_commit"], dtype=torch.float16
    )
    model = PeftModel.from_pretrained(base, str(out / "adapter")).merge_and_unload()
    target = out / "ollama"
    model.save_pretrained(str(target))
    AutoTokenizer.from_pretrained(str(out / "adapter")).save_pretrained(str(target))
    (target / "Modelfile").write_text(MODELFILE, encoding="utf-8", newline="\n")
    print(f"Copy {target} to your computer, open it and run: ollama create csx-rules")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("step", choices=("check", "train", "export"))
    parser.add_argument("--data", default="ds")
    parser.add_argument("--out", default="run1")
    parser.add_argument("--model", default=BASE_MODEL)
    parser.add_argument("--revision", help="commit of the base model, to repeat a run exactly")
    parser.add_argument("--epochs", type=float, default=3)
    parser.add_argument("--max-steps", type=int, default=-1)
    parser.add_argument("--save-steps", type=int, default=50)
    parser.add_argument("--allow-cpu", action="store_true", help="only to try the program")
    args = parser.parse_args()
    if args.step == "check":
        train_rows, val_rows, hashes = load_data(Path(args.data))
        print(f"{len(train_rows)} examples to train, {len(val_rows)} to control: data is fine")
        print(json.dumps(hashes, indent=2))
    elif args.step == "train":
        train(args)
    else:
        export(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
