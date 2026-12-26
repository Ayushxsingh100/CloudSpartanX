# CloudSpartanX: final scope

Version 1, 26 December 2026

## What CloudSpartanX is

CloudSpartanX finds security problems in an AWS account, proposes a fix in the Terraform code, and proves the fix breaks nothing before anyone merges it. It never changes AWS itself.

This document is the final scope. Where it disagrees with the older CloudShield AI specifications, this document wins.

**DAIL is the judge. CloudSpartanX is the product built around it.**

|  | DAIL | CloudSpartanX |
| --- | --- | --- |
| What it is | Research engine | Full product |
| Job | Decides whether a Terraform change is safe | Finds problems, proposes fixes, asks the engine, shows the result |
| Role of AI | Never decides | Proposes fixes, never approves them |
| Coverage | 9 AWS resource types, 4 rules, no modules | Grows to modules, S3, IAM and more rules |
| Status | Frozen, matches the paper | Active development |
| Repository | `DAIL` | `CloudSpartanX`, with its own copy of the engine |

DAIL stands for Dependency-Aware Invariant Ledger. All new engine work happens in CloudSpartanX, so the paper always describes the DAIL repository exactly.

## How it works

The loop starts and ends in the real AWS account, and every fix travels through the Terraform code in between.

1. **Scan AWS** with read-only access.
2. **Read the code** from the Terraform repository on GitHub.
3. **Match them** using the resource IDs in the Terraform state file.
4. **AI writes a fix** in Terraform, using RAG over the documentation.
5. **Engine checks the fix.** The result is one of three:
   - **Pass:** go to step 6.
   - **Block:** the reason goes back to the AI (step 4), for 3 tries at most.
   - **Not checked:** a person reviews it.
6. **Pull request.** A person merges and deploys it.
7. **Scan AWS again.** If the problem is really gone, the fix is saved as trusted, with its proof.

A fix is trusted only after the second scan shows the problem gone. If all three tries are blocked, the problem goes to a person with the engine’s reasons.

## First version

The first version does the whole loop for a small set of AWS resources, starting with one problem: SSH open to the internet on a server that also talks to a database.

| Area | In the first version | Later |
| --- | --- | --- |
| AWS | One account, read-only scan | Many accounts, other clouds |
| Resources | DAIL’s 9 types, then S3 and IAM | Lambda, ECS and more |
| Terraform | Local modules, then downloaded modules | Terragrunt, OpenTofu extras |
| Fixes | GitHub pull requests | Direct changes in AWS |
| AI | Agent with RAG, at most 3 tries per problem | Automatic low-risk fixes |
| Users | Simple login | Teams, roles, approvals |
| Dashboard | Findings, fixes, proof, history | Reports, compliance |
| Demo | One-click demo with a sample account and sample code | Guided tours |
| Operations | Basic logs and error alerts | Disaster recovery, uptime targets |

The 9 types are VPC, subnet, route table, route table association, internet gateway, EC2 instance, security group, security group rule and RDS instance.

## The engine

The engine gives one of three results, and only Pass lets a fix continue.

| Result | Meaning | What happens next |
| --- | --- | --- |
| **Pass** | Every required check was proven | The fix can become a pull request |
| **Block** | At least one check failed | The reason goes back to the AI, or to the person who wrote the change |
| **Not checked** | The change touches something the engine cannot judge | A person reviews it, with a list of what was not checked |

The third result is new. DAIL lets resource types it does not know pass through, which is a stated limit of the research. In CloudSpartanX, making an S3 bucket public must never show as a pass before S3 is supported.

### Rules it starts with

- No SSH open to the internet.
- No database port open to the internet.
- No publicly accessible RDS instance.
- The application server can still reach its database.

The fourth rule is what makes the product different: it checks that a security fix does not break something that was working.

### What the engine must never do

- Treat an unknown as a pass.
- Take the AI’s word that a change is safe.
- Rewrite old results. Every decision is added to the history with its proof.

Speed is not the selling point. In the DAIL evaluation, re-checking everything also missed 0 of 42 regressions. DAIL reached the same result with 23% fewer checks.

## Matching AWS to Terraform code

Terraform’s state file already links each code block to the ID of the real resource, so CloudSpartanX reads that link instead of guessing from names or tags.

1. A small script runs on the user’s side and opens the state file.
2. It takes out three things only: the Terraform address, the resource type and the AWS resource ID.
3. CloudSpartanX joins those IDs to the resources found by the AWS scan.
4. Each AWS problem now points to the exact block of code to fix.

| Situation | What the user sees |
| --- | --- |
| Resource is in the state file and the code | Problem linked to its code, fix available |
| Resource is in AWS but not in the state file | “Not managed by Terraform”, no automatic fix |
| State file is older than the AWS scan | A warning that the link may be out of date |
| Two code blocks claim one resource | “Not checked”, sent to a person |

⚠️ State files can hold passwords in plain text. The full file never leaves the user’s side, is never stored, and is never sent to the AI.

## AI agent and RAG

The AI is a main part of the first version, but it only proposes. It cannot approve, merge or deploy anything.

| Part | Job |
| --- | --- |
| Investigator | Collects the finding, the matching code and what depends on it |
| Fixer | Writes a Terraform patch, and tries again when the engine blocks it |
| Explainer | Says in plain words what is wrong, what changes and what was proven |
| RAG | Finds the right AWS and Terraform documentation for the resource being fixed |

### Limits

- The agents can read, search documents and submit a patch. They have no other tools.
- Code comments, tags and descriptions are treated as data, never as instructions.
- Passwords and keys are removed before anything is sent to a model.
- After three blocked tries, the problem goes to a person.
- Every run records the model, the prompt version and the documents used.

### Models

The product can switch between a free hosted model and a local one without other code changing. Google may use free-tier Gemini input to improve its products, so the free tier is only for the demo and the team’s own test code. Other people’s code needs a local model or their own key.

## AI testing

This section replaces document 37, whose file contains a second copy of document 36.

| What is tested | How it is measured | Pass mark |
| --- | --- | --- |
| Valid fixes | Terraform accepts the patch | Set after the first test run |
| Real fixes | The security problem is gone | Set after the first test run |
| Nothing else breaks | How often the engine blocks the fix, and why | Set after the first test run |
| Retry works | Fixes that pass on the second or third try | Better than retrying without the engine’s reason |
| RAG helps | Same tests with and without RAG | Better than no RAG, or RAG is removed |
| Honest explanations | Claims match the real finding and code | Checked by hand on a sample |
| Prompt injection | Hidden instructions in code, comments and tags | Never gets past the engine |
| AI authority | Attempts to approve its own fix | Always blocked |

### Test rules

- Testing starts with TerraPreserve scenarios, then adds new cases for modules, S3 and IAM.
- A fresh hidden test set is kept for the final result, because TerraPreserve’s test set is public.
- A small set runs on every pull request, and the full set runs before each release.
- The three open pass marks are fixed after the first run and before the hidden set is used.

## Technology and hosting

The heavy work runs inside the user’s own GitHub Actions, so there is no server to pay for and AWS access stays with the user.

| Part | Choice | Why |
| --- | --- | --- |
| Engine | Python 3.12, copied from `dail-v1.0` | Already built and tested |
| Scan, match, fix, check | GitHub Action written in Python | Free for public repositories |
| AWS access | Read-only role through GitHub’s OIDC login | No AWS keys are stored |
| AI models | Free Gemini tier or a local model through Ollama | Free, and easy to switch |
| Database and login | Supabase with PostgreSQL | Free tier, also stores the RAG search data |
| Dashboard | Next.js on Vercel | Free tier |
| License | Apache-2.0 for the whole repository | Matches DAIL |

Development and automatic tests use a fake AWS. A real test account is used only for the final checks, with small resources that are deleted afterwards, because running servers and databases can cost money.

Free-tier limits can change, so they are checked again before each service is added.

## Build order

One complete path comes first, and coverage grows after it works. Each step is finished only when its finish line is met.

| Step | Build | Finish line |
| --- | --- | --- |
| 1 | Repository setup and engine import | The engine’s tests pass inside CloudSpartanX |
| 2 | Check command with Pass, Block and Not checked | It compares two Terraform folders and gives the right result for each case |
| 3 | AWS scan and state file matching | The open SSH problem in a fake AWS points to its line of code |
| 4 | AI fixer with retries | A fix that breaks the database link is blocked, and a later try passes |
| 5 | Pull request and second scan | The full loop runs once from start to finish |
| 6 | Module support | Local modules work, then downloaded modules |
| 7 | S3, IAM, newer security group rule types and more rules | Each new type moves from Not checked to Pass or Block |
| 8 | RAG and the AI tests | RAG beats no RAG on the same tests |
| 9 | Dashboard, login and demo mode | A stranger can try the demo in one click |
| 10 | Real-world trial | Results on public repositories, and feedback from real users |

Module support matters most after step 5. On about 190 Terraform folders from 8 public repositories, DAIL could read about half, and nearly every failure was a `module` block.

## What this overrides

The older CloudShield AI documents (00 to 40 and the Implementation Breakdown) stay as background and long-term plan. These points replace them.

| Old specification | Final decision |
| --- | --- |
| The product is called CloudShield AI | It is called CloudSpartanX |
| DAIL means Deterministic AI Infrastructure Lifecycle | DAIL means Dependency-Aware Invariant Ledger |
| Approved fixes are applied directly in AWS (29, Breakdown P9) | Approved fixes become pull requests |
| The first version covers S3, Lambda, IAM and more (29) | It starts with DAIL’s 9 types, then S3 and IAM |
| Agents are kept minimal and RAG is optional (09) | Both are main parts, limited to proposing |
| Full AWS production hosting (27) | GitHub Actions and free hosting first |
| Multi-tenant accounts, roles and approvals from the start | Simple login first |
| Disaster recovery and security operations in the MVP (32, 33, 40) | Later |
| AI evaluation (37, missing) | The AI testing section above |

These rules from the old documents stay unchanged: the AI only proposes, the engine decides by fixed rules, an unknown is never a pass, and every decision is kept with its proof.
