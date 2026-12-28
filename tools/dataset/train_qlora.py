"""Prepared QLoRA training script for a small open model (Phase 11E).

STATUS: NOT RUN. Do not run training in this environment.
Before running on a GPU machine, check the chosen base model's licence on its model page.
"""

from __future__ import annotations

BASE_MODEL = "Qwen/Qwen2.5-3B-Instruct"  # check the licence first before any use
SEED = 20261228
PINNED_VERSIONS = {
    "torch": "2.6.0",
    "transformers": "4.49.0",
    "peft": "0.14.0",
    "bitsandbytes": "0.45.2",
    "trl": "0.15.2",
}


def build_training_config(output_dir: str = "checkpoints/csx-guard-lora") -> dict[str, object]:
    """Return a reproducible QLoRA configuration without downloading or running any model."""
    return {
        "base_model": BASE_MODEL,
        "seed": SEED,
        "output_dir": output_dir,
        "resume_from_checkpoint": True,
        "lora_r": 16,
        "lora_alpha": 32,
        "epochs": 3,
        "pinned_versions": PINNED_VERSIONS,
        "export_target": "ollama (GGUF)",
        "status": "prepared_not_run",
    }


if __name__ == "__main__":
    print(build_training_config())
