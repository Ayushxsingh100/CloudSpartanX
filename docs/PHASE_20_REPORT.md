# Phase 20 Report: Guardian and Architect

## What works

- **Guardian ready checks (`src/cloudspartanx/guardian.py`):** 7 waste/settings checks (`WASTE_UNATTACHED_VOLUME`, `WASTE_UNUSED_EIP`, `WASTE_LB_NO_HEALTHY_TARGETS`, `WASTE_STOPPED_SERVER_LARGE_DISK`, `WASTE_NAT_EMPTY_SUBNET`, `SETTINGS_OLD_INSTANCE_TYPE`, `SETTINGS_MISSING_OWNER_TAG`). Missing reads become `not_checked`, never clean.
- **Habits (`detect_habits()`):** flags `left_on_weekends` when >=3 of the last 4 complete weekends ran; fewer than 3 complete weekends returns `"not enough data"`.
- **Weekly top 3 (`weekly_top_three()`):** public databases, buckets, snapshots, and open SSH are NEVER held back (`immediate=True`). Items shown 3+ times sink below unshown items.
- **Architect (`src/cloudspartanx/architect.py`):** 12 tested setups using `Decimal` ranges, asking up to 3 questions when facts are missing, returning `"no tested setup fits"` when unmatched, flagging `over_budget`, reserving Kubernetes/ALB for explicit needs, and generating zero Terraform code.
- **CLI:** `cloudspartanx guardian --snapshot|--scan-set [--weekly]` and `cloudspartanx architect --kind ... --budget ...`.

## Simulated vs real / NOT RUN

- **NOT RUN:** testing against multi-month live AWS snapshot histories; connecting architect ranges to regional price files beyond `region` unknown marking.
