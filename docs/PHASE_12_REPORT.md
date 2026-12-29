# Phase 12 Report: Approval and Drift (No Apply)

> **Correction after the review of 29 December 2026:** These are building blocks. There are **no** tables, endpoints or commands for them yet, and nothing sends a webhook.

**Branch:** `feature/phase-12` (base: `feature/phase-10` at `cdd5d2c`, PR #11)
**Status:** DONE (no apply step built, by design — see `docs/decisions/0002-apply.md`).

## What works

- **12A–C, 12E (`src/cloudspartanx/approval.py`):** CRLF-normalized folder hashing (one changed byte changes hash), single version hash, approval state machine refusing uploaded claims and self-approval in shared projects, pre-use verifier (`verify_before_use`), and strict post-merge `Trusted` rule.
- **12D (`src/cloudspartanx/drift.py`):** read-only drift comparison comparing only shared fields; partial reads never report `missing_in_aws`.
- **12F (`src/cloudspartanx/webhook.py`):** HMAC-SHA256 signed HTTPS-only webhook helper refusing private/loopback/link-local/metadata IPs, with 5-try backoff.
- **12G (`docs/decisions/0002-apply.md`):** one-page apply architecture doc (text only, no apply workflow).
