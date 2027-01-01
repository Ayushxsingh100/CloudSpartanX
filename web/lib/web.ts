// The shapes of the answers of the newer pages. An answer of another form is an error, never a guess.

import {
  anything,
  count,
  flag,
  list,
  maybe,
  record,
  shape,
  text,
  time,
  type Read,
} from "./shape.ts";

const optional = <T>(read: Read<T>): Read<T | null> => (v, at) =>
  v === undefined || v === null ? null : read(v, at);

const amount = maybe(text); // money comes as text; null is unknown, never 0

export const readMoney = shape({
  budget_usd: amount,
  timezone: text,
  note: text,
  today: maybe(
    shape({
      monthly_label: text,
      monthly_usd: text,
      daily_usd: text,
      hourly_usd: text,
      at_least: flag,
      read_at: text,
      items: list(shape({ key: text, name: text, resource_type: text, monthly_usd: text })),
      unknown: list(shape({ key: text, name: text, why: text })),
      not_read: list(text),
      clouds: record(shape({ monthly_usd: text, at_least: flag })),
    })
  ),
  emergency: maybe(
    shape({
      resources: list(
        shape({
          key: text,
          name: text,
          resource_type: text,
          region: text,
          monthly_usd: amount,
          stop_command: amount,
          safety_note: text,
          console_url: amount,
        })
      ),
    })
  ),
  forecast: maybe(
    shape({
      month: text,
      status: text,
      measured_usd: text,
      measured_at_least: flag,
      clouds: record(shape({ measured_usd: text, at_least: flag })),
      budget_usd: amount,
      over_budget: maybe(flag),
      complete_days: count,
      low_usd: optional(text),
      middle_usd: optional(text),
      high_usd: optional(text),
    })
  ),
  days: maybe(
    shape({
      total_usd: text,
      at_least: flag,
      days: list(
        shape({
          day: text,
          cost_usd: text,
          complete: flag,
          clouds: record(shape({ cost_usd: text, at_least: flag })),
        })
      ),
    })
  ),
});

export const readWhy = shape({
  period_usd: text,
  against_usd: text,
  difference_usd: text,
  not_explained_usd: text,
  parts_usd: record(text),
  largest_cause: maybe(shape({ cause: text, name: text, amount_usd: text })),
});

export const readWhatIf = shape({
  rules: list(text),
  unknown_time_in_history: count,
  values: list(shape({ hours: count, alerts: count, saved_usd: text })),
});

const readPoint = shape({
  check_id: text,
  severity: text,
  resource_key: text,
  what: text,
  why: text,
  what_to_do: text,
});

export const readGuardian = shape({
  status: text,
  findings: list(readPoint),
  top_three: list(readPoint),
  immediate: list(readPoint),
  remaining_count: count,
  not_checked: list(text),
  habits: maybe(shape({ status: text, habits: list(shape({ habit: text })), not_judged: list(text) })),
  checks: list(shape({ title: text, aws: flag, azure: flag, gcp: flag })),
});

export const readArchitect = shape({
  status: text,
  questions: optional(list(text)),
  message: optional(text),
  title: optional(text),
  parts: optional(list(text)),
  estimate_usd_month: optional(text),
  budget_note: optional(text),
  why_not_others: optional(text),
  terraform: maybe(text),
});

const readTouched = list(shape({ key: text, edge_type: text }));
const readImpactShort = shape({
  impact_level: text,
  complete: flag,
  direct: readTouched,
  indirect: readTouched,
  unknown: readTouched,
});

export const readResourcePage = shape({
  resource_key: text,
  name: text,
  service: text,
  resource_type: text,
  region: text,
  snapshot_id: text,
  captured_at: time,
  in_newest_scan: flag,
  attributes: record(anything),
  tags: maybe(record(anything)),
  findings: list(shape({ id: text, rule: text, severity: text, state: text })),
  impact: readImpactShort,
  changes: list(shape({ at: time, what: text })),
  cost: list(shape({ kind: text, monthly_usd: amount, why_unknown: text })),
  code: list(shape({ fix_id: text, address: text })),
});

export const readFindingPage = shape({
  resource_key: text,
  explanation: text,
  evidence: maybe(
    shape({ captured_at: time, attributes: record(anything), reads: record(text) })
  ),
  tickets: list(shape({ name: text, kind: text, external_id: text, url: text })),
  fixes: list(shape({ id: text, resource: text, state: text })),
  actions: list(text),
});

export const readFixPage = shape({
  resource_key: maybe(text),
  changes: maybe(
    list(shape({ address: text, attribute: text, before: amount, after: amount }))
  ),
  impact: maybe(readImpactShort),
  decisions: list(shape({ who: text, comment: text, ended: flag, at: time })),
  asked_for_changes: maybe(shape({ who: text, comment: text })),
  passed_to: maybe(text),
  timeline: list(shape({ at: time, what: text, who: text })),
  audit_chain: text,
});

export const readSearch = shape({
  resources: list(shape({ resource_key: text, name: text, aws_id: text, resource_type: text })),
  findings: list(shape({ id: text, rule: text, resource_key: text, severity: text })),
  rules: list(shape({ id: text, words: text })),
  fixes: list(shape({ id: text, resource: text, state: text })),
});

export const readMessages = shape({
  unread: count,
  items: list(
    shape({
      id: text,
      kind: text,
      project_id: text,
      project: text,
      text: text,
      target: text,
      at: time,
      read: flag,
    })
  ),
});

export const readTiles = shape({ tiles: list(text), all: list(text) });

export const readNoteList = shape({
  items: list(
    shape({
      id: text,
      author: text,
      mine: flag,
      text: text,
      removed: flag,
      created_at: time,
      history: list(shape({ text: text, at: time })),
    })
  ),
});

export const readMonth = shape({
  month: text,
  scans: count,
  new: count,
  solved: count,
  returned: count,
  open_at_end: count,
  by_severity: record(count),
  money: shape({ cost_usd: amount, at_least: flag }),
  missing_days: list(text),
  fixes_registered: count,
  fixes_approved: count,
  fixes_trusted: count,
});

export const readReports = shape({
  plans: list(shape({ id: text, every: text, timezone: text })),
  items: list(
    shape({
      id: text,
      every: text,
      timezone: text,
      period_start: time,
      period_end: time,
      payload: shape({
        scans: list(text),
        new: list(text),
        solved: list(text),
        returned: list(text),
        waiting_fixes: list(text),
        not_read: list(text),
        money: shape({ cost_usd: amount, at_least: flag }),
      }),
    })
  ),
});

export const readJob = shape({
  id: text,
  kind: text,
  status: text,
  attempts: count,
  max_attempts: count,
  checked: optional(shape({ status: text, before_hash: text, after_hash: text })),
  error: amount,
  created_at: time,
  updated_at: time,
});

export const readAccount = shape({
  account_last4: text,
  account_hash: text,
  region: text,
  captured_at: time,
  state: text,
});

export const readConnection = shape({
  id: text,
  kind: text,
  name: text,
  state: text,
  reason: amount,
  secret_variable: amount,
  test_waiting: flag,
  test_passed: maybe(flag),
});

export const readDelivery = shape({
  id: text,
  news: text,
  status: text,
  error: amount,
  created_at: time,
});

export const readTalks = shape({ id: text, first_question: text });
const readAi = shape({ state: text, text: amount, label: text, reason: text });
export const readTalk = shape({
  messages: list(
    shape({
      question: text,
      answer: text,
      sources: list(text),
      data: record(anything),
      ai: readAi,
    })
  ),
});
export const readAnswer = shape({ talk_id: text, answer: text });

export const readStatus = shape({
  parts: shape({ api: text, database: text, background_jobs: text, messages: text }),
  data: list(shape({ region: text, captured_at: time, state: text })),
  alerts: list(shape({ severity: text, title: text, since: time })),
  approvals_stopped: flag,
});

export const readOrganisation = shape({ id: text, name: text, owner: flag });
export const readTeam = shape({ id: text, name: text, members: list(text) });
export const readPerson = shape({ user_id: text, display_name: text, administrator: flag, off: flag });
export const readProjectTeam = shape({ id: text, name: text, role: text });

export const readInvitation = shape({ id: text, role: text, expires_at: time, used: flag, revoked: flag });
export const readNewInvitation = shape({ id: text, code: text, role: text, expires_at: time });
export const readAccepted = shape({ project_id: text, role: text });

const readWindow = shape({ days: list(text), from: text, to: text, timezone: text });
export const readRules = shape({
  rules: record(
    shape({ approvals: count, roles: list(text), frozen: list(readWindow), fresh_scan: flag })
  ),
  automatic: list(shape({ environment: text, enabled: flag, kinds: list(text), daily_limit: count })),
  emergency_path: flag,
});
export const readEnvironments = shape({
  environments: list(text),
  accounts: list(shape({ account_hash: text, environment: text })),
});
export const readEmergencyFix = shape({
  id: text,
  resource: text,
  emergency_reason: text,
  emergency_review: amount,
});

const readUse = shape({ requests: count, tokens: count, usd: amount, usd_known_part: text });
const readDayLimits = shape({
  requests_per_day: count,
  tokens_per_day: count,
  usd_per_day: amount,
  set_here: flag,
});
export const readAiStatus = shape({
  model_on: flag,
  model: text,
  all_switched_off: flag,
  used_today: readUse,
  day_limits: readDayLimits,
  tasks: list(
    shape({
      name: text,
      title: text,
      switched_off: flag,
      used_today: readUse,
      day_limits: readDayLimits,
    })
  ),
});
