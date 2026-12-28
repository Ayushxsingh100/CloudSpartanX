# Data Card: CloudSpartanX Guard-Rule Synthetic Dataset (Phase 11)

- **Origin:** 100% synthetic, written in `tools/dataset/make_dataset.py`.
- **Customer data:** None.
- **External model output:** None.
- **Seed:** `20261228` (deterministic).
- **Honest split:** grouped by `(template, parameter)` with zero text overlap across `train` / `val` / `test`.
- **Validation:** every accepted example passes Phase 9's policy allowlist validator (and `verify_policy` where edge-case specs exist).
- **Known limits:** English template phrasings only; does not yet cover real user typos or domain jargon beyond the included variants.
