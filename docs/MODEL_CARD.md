# Model Card: CloudSpartanX Small Guard-Rule Model (Phase 11)

- **Status:** **NOT TRAINED / NOT RUN / OFF IN PRODUCT.**
- **Prepared base model:** `Qwen/Qwen2.5-3B-Instruct` (**check the licence first** on its model page before any training or distribution).
- **Training script:** `tools/dataset/train_qlora.py` (QLoRA, seed `20261228`, checkpoint resume).
- **Evaluation scores:** *(empty — NOT RUN)*
- **Speed / latency:** *(empty — NOT RUN)*
- **Activation rule:** stays disabled until it beats both templates and the current baseline on the held-out test set with `0` false-accepts on forbidden policies.
