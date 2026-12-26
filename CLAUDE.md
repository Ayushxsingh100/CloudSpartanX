# CloudSpartanX — Standing Rules

- `docs/SCOPE.md` is the final authority. If a prompt, the scope, and the code disagree, stop and ask.
- Work one phase at a time, on its own branch and pull request. An outside review decides if it passes. Never commit to `main` and never merge.
- Do not change anything inside `engine/` after the Phase 1 import. The product calls the engine from outside. If you think the engine must change, stop and report it.
- Never change, push to, or open anything on the DAIL repository.
- Ask before installing software, pushing, or opening a pull request.
- In Phase 1, never connect to a real AWS account, never use AWS credentials, and never run `terraform plan`, `apply`, or `destroy`.
- Quote real output. If something was not run, write `NOT RUN` and the reason. Never weaken, skip, or delete a test or change an expected number to make it pass.
- Testing: write only the tests required for the task; run only the tests of the step you are on while working; run all product tests once at the end.

## Safety rules

- An unknown is never a pass.
- The AI only proposes. Only the engine decides.
- History is only added to (append-only, hash-chained), never rewritten.
- Secrets and full Terraform state files are never stored, logged, or sent to an AI model.
- The engine uses only the Python standard library in `engine/core` and `engine/evidence`.
