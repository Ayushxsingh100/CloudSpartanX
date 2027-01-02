// The answers of the CloudSpartanX API, and the rules for showing them. No page code here.

import {
  anything,
  count,
  flag,
  list,
  maybe,
  oneOf,
  record,
  shape,
  text,
  time,
  type Read,
} from "./shape.ts";

// --- Shapes ---

export const SEVERITIES = ["Critical", "High", "Medium", "Low"] as const;
export const FINDING_STATES = [
  "open",
  "reopened",
  "acknowledged",
  "in_repair",
  "suppressed",
  "fixed",
  "closed",
] as const;
export const FIX_STATES = ["waiting", "approved", "rejected", "expired", "replaced"] as const;
/** The roles that a person can be given. `automation` is only for tokens of programs. */
export const ROLES = ["owner", "approver", "engineer", "analyst", "auditor", "viewer"] as const;
const ANY_ROLE = [...ROLES, "automation"] as const;

export const readMe = shape({ id: text, display_name: text });
// A part that the saved example, made before it existed, does not have.
const laterField: Read<string | null> = (v, at) =>
  v === undefined || v === null ? null : text(v, at);

// The saved example is older and does not say the organisation.
const organisation: Read<string> = (v, at) => (v === undefined ? "" : text(v, at));
export const readProject = shape({
  id: text,
  name: text,
  role: oneOf(...ANY_ROLE),
  organisation_id: organisation,
  created_at: time,
});
export const readMember = shape({ user_id: text, display_name: text, role: oneOf(...ANY_ROLE) });
export const readToken = shape({
  id: text,
  label: text,
  project_id: maybe(text),
  read_only: flag,
  expires_at: time,
  revoked_at: maybe(time),
});
export const readNewToken = shape({ token: text, label: text, expires_at: time });

export const readScan = shape({
  id: text,
  cloud: oneOf("aws", "azure", "gcp"),
  account_last4: text,
  account_hash: text,
  region: text,
  captured_at: time,
  freshness: oneOf("fresh", "stale", "partial", "unknown"),
  coverage: record(oneOf("complete", "partial", "failed", "not_asked", "off")),
  not_checked: list(text),
});

export const readResource = shape({
  id: text,
  snapshot_id: text,
  resource_key: maybe(text), // null: AWS gave no ID, so nothing can be matched with it
  service: text,
  resource_type: text,
  aws_id: text,
  region: text,
  name: text,
  attributes: record(anything),
});

const findingFields = {
  id: text,
  resource_key: text,
  rule: text,
  cause: text,
  severity: oneOf(...SEVERITIES),
  state: oneOf(...FINDING_STATES),
  risk_score: count,
  risk_at_least: flag,
  first_seen_at: time,
  last_seen_at: time,
  last_scan_at: time,
};
export const readFinding = shape(findingFields);

const readRiskLine: Read<{ factor: string; points: number; unknown: boolean }> = (v, at) => {
  const line = shape({ factor: text, points: count })(v, at);
  return { ...line, unknown: (v as { unknown?: unknown }).unknown === true };
};
export const readFindingDetail = shape({
  ...findingFields,
  risk_details: shape({ line_items: list(readRiskLine) }),
  accepted: maybe(shape({ reason: text, expires_at: time })),
  events: list(
    shape({
      id: text,
      event_type: text,
      to_state: maybe(text),
      reason: maybe(text),
      created_at: time,
    })
  ),
});

const RESULT_WORDS = ["breach", "clean", "not_checked"] as const;
const ruleFields = {
  id: text,
  words: text,
  plain: text,
  policy_hash: text,
  severity: oneOf(...SEVERITIES),
  state: text,
  clouds: list(text),
  last_result: maybe(
    shape({
      status: oneOf(...RESULT_WORDS),
      breaches: count,
      not_checked: count,
      snapshot_state: text,
      captured_at: maybe(time),
    })
  ),
};
export const readGuardRule = shape(ruleFields);
const readExamples = list(shape({ case: text, expected: text, actual: text }));
export const readGuardRuleDetail = shape({ ...ruleFields, examples: readExamples });
export const readReading = shape({
  status: oneOf("rule", "question", "refused"),
  message: text,
  rule: maybe(shape({ plain: text, examples: readExamples })),
  // What the rule finds in the newest scan, before it is saved. null: there is no scan.
  now: ((v, at) =>
    v === undefined || v === null
      ? null
      : shape({ status: text, breaches: count, not_checked: count })(v, at)) as Read<{
    status: string;
    breaches: number;
    not_checked: number;
  } | null>,
});
export const readNotes = shape({
  notes: list(shape({ kind: text, rules: list(text), shared: count })),
});

export const readFix = shape({
  id: text,
  resource: text,
  change_kind: text,
  pr_url: text,
  version_hash: text,
  before_hash: text,
  after_hash: text,
  reason: text,
  note: text,
  check_status: maybe(text),
  check_run_id: maybe(text),
  finding_id: maybe(text),
  created_by: maybe(text),
  approver_id: maybe(text),
  state: oneOf(...FIX_STATES),
  trusted: flag,
  trust_note: text,
  created_at: time,
  decided_at: maybe(time),
  expires_at: maybe(time),
  merged_at: maybe(time),
  emergency_review: laterField,
  emergency_by: laterField,
});

const readCost = shape({ label: text, price_date: text, excluded: list(text) });
export const readServerCheck = shape({
  payload: shape({
    outcome: text,
    reasons: list(text),
    not_checked: list(text),
    existing_problems: list(text),
    rules: list(shape({ rule: text, outcome: text, pair: text, reason: text })),
    // A check from before Phase 13 has no cost field.
    cost: ((v, at) => (v === undefined ? undefined : maybe(readCost)(v, at))) as Read<
      ReturnType<typeof readCost> | null | undefined
    >,
  }),
});

const readTouched = list(shape({ key: text, edge_type: text }));
export const readImpact = shape({
  impact_level: text,
  complete: flag,
  not_covered: text,
  truncated_reason: text,
  incomplete_reasons: list(text),
  direct: readTouched,
  indirect: readTouched,
  unknown: readTouched,
});
export const readGraph = shape({
  center: text,
  nodes: list(
    shape({ key: text, kind: text, service: text, resource_type: text, aws_id: text, name: text })
  ),
  edges: list(shape({ from: text, to: text, type: text, confidence: text })),
});

export const readAudit = shape({
  id: text,
  seq: count,
  actor_id: maybe(text),
  action: text,
  target_id: maybe(text),
  created_at: time,
});

export type Me = ReturnType<typeof readMe>;
export type Project = ReturnType<typeof readProject>;
export type Scan = ReturnType<typeof readScan>;
export type Resource = ReturnType<typeof readResource>;
export type Finding = ReturnType<typeof readFinding>;
export type GuardRule = ReturnType<typeof readGuardRule>;
export type Fix = ReturnType<typeof readFix>;
export type Graph = ReturnType<typeof readGraph>;

// --- Words and colours. Green is only for something that was really checked and is good. ---

export type Tone = "pass" | "warn" | "block" | "unknown";
export interface Label {
  word: string;
  tone: Tone;
}

const KEEP_BIG = /\b(ssh|iam|s3|rds|ebs|vpc|kms|aws|db)\b/gi;

export function plain(word: string): string {
  const spaced = word.replace(/[_.]/g, " ").trim();
  const low = /^[A-Z0-9 ]+$/.test(spaced) ? spaced.toLowerCase() : spaced;
  return (low.charAt(0).toUpperCase() + low.slice(1)).replace(KEEP_BIG, (w) => w.toUpperCase());
}

// Problems that only Azure or Google Cloud have: the same words as the command line says.
const OTHER_TITLES: Record<string, string> = {
  STORAGE_PUBLIC_ACCESS_ALLOWED: "Storage is not closed to the public",
  BUCKET_OPEN_TO_EVERYBODY: "Storage is not closed to the public",
  DATABASE_OPEN_TO_INTERNET: "Database open to the internet",
  DATABASE_OPEN_TO_ALL_OF_AZURE: "Database open to every Azure customer",
  DATABASE_WITHOUT_TLS: "Database takes connections without TLS",
  STORAGE_WITHOUT_HTTPS: "Storage takes requests without HTTPS",
  DISK_WITHOUT_OWN_KEY: "Disk without a key of your own",
  OWNER_FOR_OUTSIDERS: "Outside people hold full control",
  DEFAULT_ACCOUNT_WIDE_RIGHTS: "A default account holds wide rights",
};

// --- The three clouds (second day, E-03). A key of a resource begins with its cloud. ---

export type Cloud = "aws" | "azure" | "gcp";
export const CLOUDS: Record<Cloud, string> = { aws: "AWS", azure: "Azure", gcp: "Google Cloud" };

export function cloudOf(key: string | null): Cloud {
  const word = (key ?? "").split(":", 1)[0];
  return word === "azure" || word === "gcp" ? word : "aws";
}

const KINDS: Record<string, string> = {
  "azure network/virtual_network": "Virtual network",
  "azure network/subnet": "Subnet",
  "azure network/security_group": "Network security group",
  "azure network/security_rule": "Security rule",
  "azure network/interface": "Network interface",
  "azure network/public_address": "Public IP address",
  "azure compute/virtual_machine": "Virtual machine",
  "azure compute/disk": "Managed disk",
  "azure storage/account": "Storage account",
  "azure sql/server": "SQL server",
  "azure sql/firewall_rule": "SQL firewall rule",
  "azure postgresql/server": "PostgreSQL server",
  "azure postgresql/firewall_rule": "PostgreSQL firewall rule",
  "azure authorization/role_assignment": "Role assignment",
  "gcp compute/network": "VPC network",
  "gcp compute/subnetwork": "Subnet",
  "gcp compute/firewall": "Firewall rule",
  "gcp compute/policy_rule": "Firewall policy rule",
  "gcp compute/instance": "VM instance",
  "gcp compute/disk": "Persistent disk",
  "gcp compute/address": "IP address",
  "gcp storage/bucket": "Cloud Storage bucket",
  "gcp sql/instance": "Cloud SQL instance",
  "gcp iam/service_account": "Service account",
  "gcp project/binding": "Project role",
};

/** What the cloud itself calls this kind of thing. */
export function kindName(cloud: Cloud, service: string, type: string): string {
  return KINDS[`${cloud} ${service}/${type}`] ?? plain(type);
}

export function ruleTitle(rule: string): string {
  if (rule.startsWith("GUARD_RULE:")) return "Guard rule broken";
  if (rule in OTHER_TITLES) return OTHER_TITLES[rule];
  return plain(rule);
}

export function severityTone(severity: string): Tone {
  if (severity === "Critical" || severity === "High") return "block";
  return severity === "Medium" ? "warn" : "unknown";
}

export function findingLabel(state: string): Label {
  if (state === "open") return { word: "Open", tone: "warn" };
  if (state === "reopened") return { word: "Open again", tone: "warn" };
  if (state === "acknowledged") return { word: "Seen, still open", tone: "warn" };
  if (state === "in_repair") return { word: "Being repaired", tone: "warn" };
  if (state === "fixed") return { word: "Fixed", tone: "pass" };
  if (state === "suppressed") return { word: "Accepted for now", tone: "unknown" };
  if (state === "closed") return { word: "Rule switched off", tone: "unknown" };
  return { word: "Unknown", tone: "unknown" };
}

export function scanLabel(freshness: string): Label {
  if (freshness === "fresh") return { word: "Complete and fresh", tone: "pass" };
  if (freshness === "stale") return { word: "Older than one day", tone: "warn" };
  if (freshness === "partial") return { word: "Not complete", tone: "warn" };
  return { word: "Unknown", tone: "unknown" };
}

/** A rule result counts only for the scan it was made on, and only while the rule is on. */
export function guardLabel(rule: Pick<GuardRule, "state" | "last_result">): Label {
  const last = rule.last_result;
  if (rule.state !== "on") return { word: "Not running", tone: "unknown" };
  if (last === null) return { word: "Not checked yet", tone: "unknown" };
  if (last.status === "breach") return { word: `${last.breaches} broken`, tone: "block" };
  if (last.status === "clean" && last.not_checked === 0 && last.snapshot_state === "fresh") {
    return { word: "Kept in the last scan", tone: "pass" };
  }
  return { word: "Not checked", tone: "unknown" };
}

export function outcomeLabel(outcome: string | null): Label {
  const low = (outcome ?? "").toLowerCase();
  if (low === "pass") return { word: "Pass", tone: "pass" };
  if (low === "block") return { word: "Block", tone: "block" };
  return { word: "Not checked", tone: "unknown" };
}

export function fixLabel(fix: Pick<Fix, "state" | "trusted" | "merged_at">): Label {
  if (fix.trusted) return { word: "Trusted", tone: "pass" };
  if (fix.merged_at) return { word: "Merged, not proven yet", tone: "warn" };
  if (fix.state === "waiting") return { word: "Waits for a decision", tone: "warn" };
  if (fix.state === "approved") return { word: "Approved", tone: "pass" };
  if (fix.state === "rejected") return { word: "Rejected", tone: "block" };
  if (fix.state === "expired") return { word: "Approval has ended", tone: "unknown" };
  return { word: "Replaced by a newer one", tone: "unknown" };
}

export function isOpen(finding: Pick<Finding, "state">): boolean {
  // Seen or being repaired is still a problem until a scan no longer finds it.
  return ["open", "reopened", "acknowledged", "in_repair"].includes(finding.state);
}

export function scoreText(finding: Pick<Finding, "risk_score" | "risk_at_least">): string {
  return finding.risk_at_least ? `at least ${finding.risk_score}` : String(finding.risk_score);
}

/** The newest scan of each account and region. The API gives the newest first. */
export function latestScans(scans: Scan[]): Scan[] {
  const seen = new Set<string>();
  return scans.filter((s) => {
    const place = `${s.account_hash}:${s.region}`;
    return seen.has(place) ? false : Boolean(seen.add(place));
  });
}

/** The key without the long account code, for people. */
export function shortKey(key: string): string {
  const parts = key.split(":");
  if ((parts[0] === "azure" || parts[0] === "gcp") && parts.length > 5) {
    const path = parts.slice(5).join(":").split("/");
    // A rule or a subnet is named with the thing that holds it: its own name says too little.
    const inner = /rule|subnet$/.test(parts[4]) && path.length > 2;
    const name = inner ? `${path[path.length - 3]}/${path[path.length - 1]}` : path[path.length - 1];
    return `${kindName(parts[0], parts[3], parts[4])} ${name}`;
  }
  return parts[0] === "aws" && parts.length > 5
    ? `${parts[3]} ${plain(parts[4]).toLowerCase()} ${parts.slice(5).join(":")}`
    : key;
}

export function ageText(at: string, now: number): string {
  const minutes = Math.floor((now - Date.parse(at)) / 60_000);
  if (Number.isNaN(minutes)) return "at an unknown time";
  if (minutes < 1) return "just now";
  const [n, unit] =
    minutes < 60
      ? [minutes, "minute"]
      : minutes < 2880
        ? [Math.floor(minutes / 60), "hour"]
        : [Math.floor(minutes / 1440), "day"];
  return n === 0 ? "just now" : `${n} ${unit}${n === 1 ? "" : "s"} ago`;
}

/** What the head of the dashboard says. It never says that everything is fine without a proof. */
export function overall(openCount: number, more: boolean, scans: Scan[]): Label {
  if (openCount > 0) {
    return { word: `${more ? "At least " : ""}${openCount} open findings`, tone: "warn" };
  }
  if (scans.length === 0) return { word: "Not checked: there is no scan yet", tone: "unknown" };
  if (more || scans.some((s) => s.freshness !== "fresh")) {
    return { word: "Not checked completely", tone: "unknown" };
  }
  return { word: "No open findings in the last scan", tone: "pass" };
}

// --- Who may do what. The server decides in any case. ---

export function roleName(role: string): string {
  return role === "owner" ? "Administrator" : plain(role);
}

/** Decide about a fix and switch guard rules. */
export function canWrite(role: string): boolean {
  return role === "owner" || role === "approver";
}

/** Suppress findings, and write and try guard rules. */
export function canTriage(role: string): boolean {
  return canWrite(role) || role === "analyst";
}

/** Upload, register a fix and say that it is merged. */
export function canUpload(role: string): boolean {
  return canWrite(role) || role === "engineer";
}

/** Why this person cannot approve this fix, or an empty text. */
export function approveBlock(
  fix: Pick<Fix, "state" | "check_status" | "created_by">,
  who: { id: string; role: string; members: number }
): string {
  if (fix.state !== "waiting") return "A decision is only possible while it waits.";
  if (!canWrite(who.role)) return `Your role is ${who.role}. An owner or approver must decide.`;
  if (fix.check_status !== "pass") return "Only a change with a Pass from the server can be approved.";
  if (fix.created_by === null) return "Its author has left. It must be registered again.";
  if (fix.created_by === who.id && who.members > 1) {
    return "This is your own change. Another owner or approver must approve it.";
  }
  return "";
}

// --- Export and links ---

/** One CSV cell. A text that a spreadsheet would run as a formula gets a ' in front. */
export function csvCell(value: string | number): string {
  const raw = String(value);
  const safe = typeof value === "string" && /^\s*[=+\-@]|^[\t\r]/.test(raw) ? `'${raw}` : raw;
  return `"${safe.replace(/"/g, '""')}"`;
}

export function buildCsv(rows: (string | number)[][]): string {
  return rows.map((r) => r.map(csvCell).join(",")).join("\r\n");
}

export function safeHttpsUrl(url: string): string | null {
  try {
    const parsed = new URL(url);
    return parsed.protocol === "https:" ? parsed.toString() : null;
  } catch {
    return null;
  }
}

/** The address of the API: https, or this computer. Anything else would leak the token. */
export function safeApiUrl(raw: string): string | null {
  try {
    const url = new URL(raw);
    const local = ["127.0.0.1", "localhost"].includes(url.hostname);
    const good = url.protocol === "https:" || (url.protocol === "http:" && local);
    return good && !url.username && !url.search ? url.href.replace(/\/+$/, "") : null;
  } catch {
    return null;
  }
}

// --- The drawing of the map ---

export interface Placed {
  key: string;
  x: number;
  y: number;
}

/** Columns: users of the resource on the left, what it needs on the right. */
export function placeNodes(graph: Graph, column: number, row: number): Placed[] {
  const level = new Map([[graph.center, 0]]);
  const queue = [graph.center];
  for (let key = queue.shift(); key !== undefined; key = queue.shift()) {
    const here = level.get(key) ?? 0;
    for (const e of graph.edges) {
      const [next, step] = e.from === key ? [e.to, 1] : e.to === key ? [e.from, -1] : ["", 0];
      if (next && !level.has(next)) {
        level.set(next, here + step);
        queue.push(next);
      }
    }
  }
  const columns = new Map<number, string[]>();
  for (const [key, n] of level) columns.set(n, [...(columns.get(n) ?? []), key]);
  const first = Math.min(...columns.keys());
  const tallest = Math.max(...[...columns.values()].map((c) => c.length));
  return [...columns].flatMap(([n, keys]) =>
    keys.map((key, i) => ({
      key,
      x: (n - first) * column,
      y: (i + (tallest - keys.length) / 2) * row,
    }))
  );
}
