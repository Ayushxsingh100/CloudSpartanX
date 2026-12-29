export type CoverageState = "fresh" | "stale" | "partial" | "unknown";

export interface PlatformResource {
  key: string;
  name: string;
  service: string;
  type: string;
  region: string;
  findingsCount: number;
  coverage: CoverageState;
}

export interface PlatformFinding {
  id: string;
  rule: string;
  severity: "Critical" | "High" | "Medium" | "Low";
  state: "open" | "fixed" | "reopened" | "suppressed";
  score: number;
  atLeast: boolean;
  scoreLines: string[];
  resourceKey: string;
  history: string[];
}

export interface GraphNode {
  key: string;
  label: string;
  kind: "aws" | "code_only" | "unknown";
  x: number;
  y: number;
}

export interface GraphEdge {
  from: string;
  to: string;
  type: string;
  confidence: "confirmed" | "declared" | "inferred" | "unknown";
}

export interface GuardRuleItem {
  id: string;
  name: string;
  plainWords: string;
  realCheck: string;
  state: "verified" | "draft" | "on" | "off";
  status: "breach" | "clean" | "not_checked";
  cases: string[];
}

export interface ApprovalItem {
  id: string;
  resource: string;
  version: string;
  checkOutcome: "PASS" | "BLOCK" | "NOT_CHECKED";
  notChecked: string[];
  cost: string;
  impact: string;
  state: "waiting" | "approved" | "rejected";
}

export interface AuditItem {
  seq: number;
  action: string;
  actor: string;
  target: string;
  at: string;
}

/** Neutralize CSV spreadsheet formula injection (=, +, -, @). */
export function csvCell(value: string | number): string {
  const raw = String(value);
  const safe = /^[=+\-@]/.test(raw) ? `'${raw}` : raw;
  return `"${safe.replace(/"/g, '""')}"`;
}

export function buildCsv(headers: string[], rows: (string | number)[][]): string {
  return [headers.map(csvCell).join(","), ...rows.map((r) => r.map(csvCell).join(","))].join("\n");
}

/** Allow only https: links. */
export function safeHttpsUrl(url: string): string | null {
  try {
    const parsed = new URL(url);
    return parsed.protocol === "https:" ? parsed.toString() : null;
  } catch {
    return null;
  }
}

/** Every page below still shows built-in examples. Change this only when a page reads the API. */
export function isExampleMode(): boolean {
  return true;
}

export const EXAMPLE_RESOURCES: PlatformResource[] = [
  {
    key: "aws:example:us-east-1:ec2:instance:i-app01",
    name: "app-server",
    service: "ec2",
    type: "instance",
    region: "us-east-1",
    findingsCount: 1,
    coverage: "fresh",
  },
  {
    key: "aws:example:us-east-1:ec2:security_group:sg-app",
    name: "sg-app",
    service: "ec2",
    type: "security_group",
    region: "us-east-1",
    findingsCount: 1,
    coverage: "fresh",
  },
  {
    key: "aws:example:us-east-1:rds:db_instance:db-main",
    name: "db-main",
    service: "rds",
    type: "db_instance",
    region: "us-east-1",
    findingsCount: 0,
    coverage: "fresh",
  },
  {
    key: "aws:example:us-east-1:lambda:function:fn-worker",
    name: "fn-worker",
    service: "lambda",
    type: "function",
    region: "us-east-1",
    findingsCount: 1,
    coverage: "partial",
  },
];

export const EXAMPLE_FINDINGS: PlatformFinding[] = [
  {
    id: "f-001",
    rule: "SSH_OPEN_TO_INTERNET",
    severity: "High",
    state: "open",
    score: 85,
    atLeast: false,
    scoreLines: ["severity:high (+50)", "internet_reachable (+20)", "reaches_db (+15)"],
    resourceKey: "aws:example:us-east-1:ec2:security_group:sg-app",
    history: ["opened (2026-12-28T10:00:00Z)"],
  },
  {
    id: "f-002",
    rule: "LAMBDA_OUTDATED_RUNTIME",
    severity: "Medium",
    state: "open",
    score: 30,
    atLeast: true,
    scoreLines: ["severity:medium (+30)", "internet_reachable (unknown)", "reaches_db (unknown)"],
    resourceKey: "aws:example:us-east-1:lambda:function:fn-worker",
    history: ["opened (2026-12-28T10:00:00Z)"],
  },
];

export const EXAMPLE_GRAPH_NODES: GraphNode[] = [
  { key: "sg-app", label: "sg-app", kind: "aws", x: 120, y: 120 },
  { key: "i-app01", label: "app-server", kind: "aws", x: 340, y: 60 },
  { key: "db-main", label: "db-main", kind: "aws", x: 340, y: 180 },
  { key: "subnet-missing", label: "subnet-unknown", kind: "unknown", x: 560, y: 120 },
];

export const EXAMPLE_GRAPH_EDGES: GraphEdge[] = [
  { from: "i-app01", to: "sg-app", type: "uses_security_group", confidence: "confirmed" },
  { from: "db-main", to: "sg-app", type: "uses_security_group", confidence: "confirmed" },
  { from: "i-app01", to: "subnet-missing", type: "in_subnet", confidence: "unknown" },
];

export const EXAMPLE_GUARD_RULES: GuardRuleItem[] = [
  {
    id: "g-1",
    name: "gpu-max-6h",
    plainWords: "No GPU server runs longer than 6 hours.",
    realCheck: "Checks aws.ec2 where InstanceType matches ^(p|g|trn|inf)[0-9] and instance-age > 6h.",
    state: "verified",
    status: "clean",
    cases: ["over 6h -> breach", "exactly 6h -> clean", "missing LaunchTime -> not_checked"],
  },
  {
    id: "g-2",
    name: "rds-storage-encrypted",
    plainWords: "All RDS databases must encrypt storage.",
    realCheck: "Checks aws.rds where StorageEncrypted == false (missing field -> not_checked).",
    state: "on",
    status: "not_checked",
    cases: ["encrypted=false -> breach", "encrypted=true -> clean", "missing field -> not_checked"],
  },
];

export const EXAMPLE_APPROVALS: ApprovalItem[] = [
  {
    id: "ap-1",
    resource: "aws_security_group.app",
    version: "v-9f452d6a",
    checkOutcome: "PASS",
    notChecked: ["Nothing left unjudged"],
    cost: "+$0.00/month (no instance count change)",
    impact: "limited (2 dependents)",
    state: "waiting",
  },
];

export const EXAMPLE_AUDIT: AuditItem[] = [
  { seq: 1, action: "snapshot.uploaded", actor: "owner", target: "snap-001", at: "2026-12-28T10:00:00Z" },
  { seq: 2, action: "finding.opened", actor: "system", target: "f-001", at: "2026-12-28T10:00:01Z" },
  { seq: 3, action: "guard.verified", actor: "owner", target: "g-1", at: "2026-12-28T10:05:00Z" },
];
