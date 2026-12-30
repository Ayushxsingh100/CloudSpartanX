# Phase 18 Report: A Guard That Is Always Awake

## What works

- **Watcher & state machine (`src/cloudspartanx/watcher.py`):**
  - Pure transition function `next_watch_state()` across `watched`, `warning`, `alert`, `snoozed`, `resolved`, plus separate `not_checked` flag.
  - Incomplete/unknown reads never resolve or open alerts. Three consecutive blind rounds enqueue `"guard cannot see"`; recovery enqueues `"guard can see again"`.
  - Crash-safe PID lock (`WatchLock`) prevents two watchers sharing one data directory.
  - SQLite state (`watcher.db`) with 90-day snapshot retention and transactional outbox (`sent`, `attempts`, `MAX_SEND_TRIES=5`) reusing the same `message_id`.
  - Snooze (`watch snooze`): future end time required, max 30 days, scoped strictly to `(rule_id, resource_key)`.
- **Notifiers (`src/cloudspartanx/notifier.py`):**
  - Telegram, SMTP (TLS), Slack webhook, and signed HTTPS webhook (`webhook.py`).
  - Credentials read from env vars only; bot token never enters logs, errors, or SQLite.
  - Escapes Markdown/HTML and strips CR/LF header injection; omits resource names unless `--include-names` is explicitly enabled.
- **Extra rule helpers (`src/cloudspartanx/guard_extra.py`):**
  - `STARTER_RULES` (6 beginner rules, all disabled by default) via `cloudspartanx guard starter`.
  - `evaluate_hour_limit()` (75% warning threshold), DST-safe `is_night_or_weekend()` (`ZoneInfo`, asks for timezone when missing), `check_expiry_tag()`, and `free_tier_question()`.
  - `cloudspartanx guard score --data <dir>` (`too early` under 14 days, `likely too noisy` above 1 alert/day avg).
- **CLI:** `watch --once --fake --data`, `watch snooze`, `watch test-message`, `guard starter`, `guard score`.

## Simulated vs real / NOT RUN

- **Simulated only:** all notifier tests use recording/failing fake channels; `watch --fake --once` runs in moto.
- **NOT RUN:** live Telegram/SMTP/Slack/webhook delivery, multi-day live watch daemon runs, re-scoring the 306-sentence model eval set.
