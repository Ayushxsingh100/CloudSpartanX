export const RUN_SCHEMA = "cloudspartanx-run-1";
export const MAX_UPLOAD_BYTES = 500_000;

export type RunStatus = "trusted" | "waiting_for_second_scan" | "needs_person";

export interface RunFinding {
  address: string;
  group: string;
  type: string;
  severity: string;
  file: string;
  line: number;
  description: string;
}

export interface RunTry {
  number: number;
  result: string;
  reason: string;
  documents: string[];
}

export interface RunRule {
  rule: string;
  outcome: string;
  pair: string;
  reason: string;
}

export interface RunCheck {
  outcome: string;
  rules: RunRule[];
  not_checked: string[];
  existing_problems: string[];
}

export interface RunSecondScan {
  trusted: boolean;
  reasons: string[];
}

export interface RunAiExplanation {
  problem: string;
  change: string;
  proof: string;
}

export interface RunDocument {
  schema: "cloudspartanx-run-1";
  created_at: string;
  simulated_aws: boolean;
  status: RunStatus;
  model: string;
  model_notice: string;
  finding: RunFinding;
  tries: RunTry[];
  check: RunCheck;
  diff: string;
  second_scan: RunSecondScan | null;
  ai_explanation?: RunAiExplanation;
}

export interface RunRow {
  id: string;
  created_at: string;
  run: unknown;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

export function statusLabel(status: unknown): {
  label: string;
  tone: "pass" | "warn" | "block" | "unknown";
} {
  switch (status) {
    case "trusted":
      return { label: "Trusted", tone: "pass" };
    case "waiting_for_second_scan":
      return { label: "Waiting for the second scan", tone: "warn" };
    case "needs_person":
      return { label: "Needs a person", tone: "block" };
    default:
      return { label: "Unknown", tone: "unknown" };
  }
}

export function outcomeTone(outcome: unknown): "pass" | "block" | "warn" | "unknown" {
  switch (outcome) {
    case "PASS":
      return "pass";
    case "BLOCK":
    case "REFUSED":
      return "block";
    case "NOT_CHECKED":
      return "warn";
    default:
      return "unknown";
  }
}

export function outcomeWord(outcome: unknown): string {
  switch (outcome) {
    case "PASS":
      return "Pass";
    case "BLOCK":
      return "Block";
    case "REFUSED":
      return "Refused";
    case "NOT_CHECKED":
      return "Not checked";
    default:
      return "Unknown";
  }
}

export function formatDate(value: unknown): string {
  if (typeof value !== "string" || !value.trim()) {
    return "Unknown date";
  }
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    return value;
  }
  return parsed.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function validateRunDocument(value: unknown): {
  ok: true;
  run: RunDocument;
} | {
  ok: false;
  error: string;
} {
  if (!isObject(value)) {
    return { ok: false, error: "The file must contain a JSON object." };
  }
  if (value.schema !== RUN_SCHEMA) {
    return { ok: false, error: `Schema must be "${RUN_SCHEMA}".` };
  }
  if (typeof value.created_at !== "string") {
    return { ok: false, error: "Missing created_at field." };
  }
  if (typeof value.simulated_aws !== "boolean") {
    return { ok: false, error: "Missing simulated_aws field." };
  }
  if (
    value.status !== "trusted" &&
    value.status !== "waiting_for_second_scan" &&
    value.status !== "needs_person"
  ) {
    return { ok: false, error: "Invalid status value." };
  }
  if (typeof value.model !== "string" || typeof value.model_notice !== "string") {
    return { ok: false, error: "Missing model fields." };
  }
  if (!isObject(value.finding)) {
    return { ok: false, error: "Missing finding object." };
  }
  const f = value.finding;
  if (
    typeof f.address !== "string" ||
    typeof f.group !== "string" ||
    typeof f.type !== "string" ||
    typeof f.severity !== "string" ||
    typeof f.file !== "string" ||
    typeof f.line !== "number" ||
    typeof f.description !== "string"
  ) {
    return { ok: false, error: "Invalid finding fields." };
  }
  if (!Array.isArray(value.tries)) {
    return { ok: false, error: "Missing tries list." };
  }
  for (const t of value.tries) {
    if (
      !isObject(t) ||
      typeof t.number !== "number" ||
      typeof t.result !== "string" ||
      typeof t.reason !== "string" ||
      !isStringArray(t.documents)
    ) {
      return { ok: false, error: "Invalid try entry." };
    }
  }
  if (!isObject(value.check)) {
    return { ok: false, error: "Missing check object." };
  }
  const c = value.check;
  if (
    typeof c.outcome !== "string" ||
    !Array.isArray(c.rules) ||
    !isStringArray(c.not_checked) ||
    !isStringArray(c.existing_problems)
  ) {
    return { ok: false, error: "Invalid check fields." };
  }
  for (const r of c.rules) {
    if (
      !isObject(r) ||
      typeof r.rule !== "string" ||
      typeof r.outcome !== "string" ||
      typeof r.pair !== "string" ||
      typeof r.reason !== "string"
    ) {
      return { ok: false, error: "Invalid rule entry." };
    }
  }
  if (typeof value.diff !== "string") {
    return { ok: false, error: "Missing diff field." };
  }
  if (value.second_scan !== null) {
    if (
      !isObject(value.second_scan) ||
      typeof value.second_scan.trusted !== "boolean" ||
      !isStringArray(value.second_scan.reasons)
    ) {
      return { ok: false, error: "Invalid second_scan field." };
    }
  }

  if (value.ai_explanation !== undefined) {
    if (
      !isObject(value.ai_explanation) ||
      typeof value.ai_explanation.problem !== "string" ||
      typeof value.ai_explanation.change !== "string" ||
      typeof value.ai_explanation.proof !== "string"
    ) {
      return { ok: false, error: "Invalid ai_explanation field." };
    }
  }

  // "Trusted" needs its proof in the same file: a passed check and a second scan that agrees.
  const proven = c.outcome === "PASS" && isObject(value.second_scan) && value.second_scan.trusted;
  if ((value.status === "trusted") !== Boolean(proven)) {
    return { ok: false, error: "The status does not match the proof in the file." };
  }

  return { ok: true, run: value as unknown as RunDocument };
}

/** The status to show in a list. A run that is not valid is never shown as safe. */
export function safeStatus(run: unknown): unknown {
  const checked = validateRunDocument(run);
  return checked.ok ? checked.run.status : undefined;
}

export function safeFindingSummary(run: unknown): string {
  if (!isObject(run) || !isObject(run.finding)) {
    return "Unknown finding";
  }
  const desc = typeof run.finding.description === "string" ? run.finding.description.trim() : "";
  if (desc) {
    return desc;
  }
  const addr = typeof run.finding.address === "string" ? run.finding.address.trim() : "";
  return addr || "Unknown finding";
}

export function safeModelName(run: unknown): string {
  if (!isObject(run) || typeof run.model !== "string" || !run.model.trim()) {
    return "Unknown";
  }
  return run.model;
}
