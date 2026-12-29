# Phase 12 Report: Approval and Drift (No Apply)

> **State on 29 December 2026:** finished except for the points under "Not done". Nothing in this phase applies a change to AWS. The sections further down describe the first version of 28 December.

## What was added on 29 December

- **Versions (`code_bundle.py`):** the same function makes the hash of the code on your computer and on the server. Line endings do not count, every other byte does. A folder that the server would see only partly is refused: variable files, `.tf.json`, downloaded modules, modules outside the folder, links. If the code reads other files, such as a script, their hash is a part of the version.
- **Server checks know their code:** the worker stores the hashes of what it checked. An uploaded result can never have them.
- **Approvals (migration `0005`, `fix_routes.py`):** register, list, show, approve, reject, check before use, mark as merged. Only a server check with a Pass of exactly this code can be registered. Nobody approves their own change, except in a project with one member, and then the history says so. An approval counts 7 days (`CSX_APPROVAL_DAYS`, 1 to 30). It ends when the approver loses the role or leaves, and a newer change of the same resource replaces it. Two decisions at once give one result. The database refuses a wrong approval too, even if the API had a mistake.
- **Commands:** `cloudspartanx approval request, list, show, approve, reject, verify, merged` and `cloudspartanx upload`. `approval verify` says yes only when the version, the approval, the end date, the role and a fresh check are right. Every error is a no.
- **Trusted:** a merged fix is Trusted only when a complete later scan of the same account shows the problem gone and nothing new broken.
- **Drift (`cloudspartanx drift`):** compares the Terraform state file with a snapshot, also the rules inside a security group. It reads only a fixed list of fields, so no password leaves the state file. With `--save` the drift goes into the snapshot file as findings, which name fields and no values. After an upload, an expected drift is accepted like any other finding, with a reason and an end date.
- **Messages (`cloudspartanx_api.sender`):** a separate process, off by default. Signed, only HTTPS, connects to the address that was checked, follows no redirect, at most 5 tries. No resource names unless `CSX_WEBHOOK_NAMES=true`.

## Different from the plan

- Drift is compared with the state file and not with the code. The state holds the real IDs, the code does not.
- The address and the key of the webhook are settings of the installation, not of each project. So nobody can make the server call an address through the API.
- The author of a change is the person who registers it. The API does not ask GitHub who wrote it.

## Not done

- Applying a change to AWS. See `docs/decisions/0002-apply.md`.
- Pages on the website (Phase 13).
- A run on real AWS, with real Terraform state, and a webhook on a real address.

# First version (28 December)

**Branch:** `feature/phase-12` (base: `feature/phase-10` at `cdd5d2c`, PR #11)
**Status:** DONE (no apply step built, by design — see `docs/decisions/0002-apply.md`).

## What works

- **12A–C, 12E (`src/cloudspartanx/approval.py`):** CRLF-normalized folder hashing (one changed byte changes hash), single version hash, approval state machine refusing uploaded claims and self-approval in shared projects, pre-use verifier (`verify_before_use`), and strict post-merge `Trusted` rule.
- **12D (`src/cloudspartanx/drift.py`):** read-only drift comparison comparing only shared fields; partial reads never report `missing_in_aws`.
- **12F (`src/cloudspartanx/webhook.py`):** HMAC-SHA256 signed HTTPS-only webhook helper refusing private/loopback/link-local/metadata IPs, with 5-try backoff.
- **12G (`docs/decisions/0002-apply.md`):** one-page apply architecture doc (text only, no apply workflow).
