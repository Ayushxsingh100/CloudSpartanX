# Phase 19 Report: The Money Guard

## What works

- **Region price loading (`src/cloudspartanx/money.py`):** `load_region_prices()` loads `prices_<region>.json` and returns `None` if absent (never falls back to another region).
- **Decimal-only math (`money.py`):**
  - `cost_today()`: hourly/daily/monthly `Decimal` estimates, stopped servers cost disks only, missing prices listed by name with `"at least $X/month"`.
  - `compute_history_cost()`: gaps longer than 3x usual interval are tracked as `unknown_hours`.
  - `forecast_month()`: low/expected/high from last 7 complete days (needs >=3), handles `budget_usd == 0` without division by zero, flags `over_budget` and `daily_spike_over_20pct`.
  - `explain_bill_change()`: exact `Decimal` decomposition (`new_resource`, `removed_resource`, `runtime_change`, `size_or_type_change`, `price_list_change`, `unknown`, `not_explained`); verified over 200 random histories.
  - `whatif_hours()`: replays hour thresholds assuming stop within 2h of alert.
  - `emergency_view()`: highest-cost running resources first; databases and `Environment=production` show `"check first"` with no stop command; strict AWS ID regex refuses dangerous names.
  - `fetch_cost_explorer_bill()`: off by default; `ce:GetCostAndUsage` is NOT in `READ_ONLY_OPERATIONS` and is blocked by the read-only guard.
- **CLI:** `cloudspartanx money today|forecast|whatif|emergency|bill`.

## Simulated vs real / NOT RUN

- **NOT RUN:** downloading additional regional AWS price lists (`ap-south-1`, `eu-west-1`, `eu-central-1`, `us-west-2`), live AWS Cost Explorer API calls.
