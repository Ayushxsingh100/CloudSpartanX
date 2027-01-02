import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";

import * as p from "./platform.ts";
import { list, maybe, shape, ShapeError, text, type Read } from "./shape.ts";
import * as w from "./web.ts";

const page = <T>(read: Read<T>) => shape({ items: list(read), next_cursor: maybe(text) });
const items = <T>(read: Read<T>) => shape({ items: list(read) });

const SHAPES: [RegExp, Read<unknown>][] = [
  [/^\/v1\/me$/, p.readMe],
  [/^\/v1\/tokens$/, items(p.readToken)],
  [/^\/v1\/projects\?/, page(p.readProject)],
  [/\/members$/, items(p.readMember)],
  [/\/guard\/rules$/, items(p.readGuardRule)],
  [/\/guard\/rules\/[^/]+$/, p.readGuardRuleDetail],
  [/\/guard\/conflicts$/, p.readNotes],
  [/\/audit\?/, page(p.readAudit)],
  [/\/snapshots\?/, page(p.readScan)],
  [/\/resources\?/, page(p.readResource)],
  [/\/graph\?/, p.readGraph],
  [/\/impact\?/, p.readImpact],
  [/\/findings\?/, page(p.readFinding)],
  [/\/findings\/[^/]+$/, p.readFindingDetail],
  [/\/fixes\?/, page(p.readFix)],
  [/\/runs\/[^/]+$/, p.readServerCheck],
  // The pages of Phase 25.
  [/\/money$/, w.readMoney],
  [/\/money\/whatif$/, w.readWhatIf],
  [/\/guardian$/, w.readGuardian],
  [/\/dashboard$/, w.readTiles],
  [/\/accounts$/, items(w.readAccount)],
  [/\/reports$/, w.readReports],
  [/\/status$/, w.readStatus],
  [/\/reports\/month\?/, w.readMonth],
  [/^\/v1\/messages$/, w.readMessages],
  [/\/jobs\?/, page(w.readJob)],
  [/\/connections$/, items(w.readConnection)],
  [/\/deliveries$/, items(w.readDelivery)],
  [/\/chat$/, items(w.readTalks)],
  [/\/chat\/[^/]+$/, w.readTalk],
  [/\/resource\?/, w.readResourcePage],
  [/\/notes\?/, w.readNoteList],
  [/\/findings\/[^/]+\/page$/, w.readFindingPage],
  [/\/fixes\/[^/]+\/page$/, w.readFixPage],
];
const example = JSON.parse(readFileSync(new URL("../data/example-api.json", import.meta.url), "utf8"));

test("every saved answer of the API has the shape that the pages expect", () => {
  const used = new Set<RegExp>();
  for (const [path, answer] of Object.entries(example.answers)) {
    const found = SHAPES.filter(([name]) => name.test(path));
    assert.equal(found.length, 1, path);
    found[0][1](answer, path);
    used.add(found[0][0]);
  }
  assert.equal(used.size, SHAPES.length);
});

test("a wrong shape and an unknown word are errors", () => {
  const good = Object.entries(example.answers).find(([k]) => k.includes("/findings?"))![1] as {
    items: Record<string, unknown>[];
  };
  for (const change of [{ state: "great" }, { risk_score: "85" }, { severity: null }]) {
    const bad = { ...good, items: [{ ...good.items[0], ...change }] };
    assert.throws(() => page(p.readFinding)(bad, "answer"), ShapeError);
  }
  assert.throws(() => page(p.readFinding)(null, "answer"), ShapeError);
});

test("green only for something that was checked and is good", () => {
  const result = { status: "clean", breaches: 0, not_checked: 0, snapshot_state: "fresh", captured_at: null } as const;
  assert.equal(p.guardLabel({ state: "on", last_result: result }).tone, "pass");
  for (const rule of [
    { state: "on", last_result: null },
    { state: "off", last_result: result },
    { state: "on", last_result: { ...result, not_checked: 1 } },
    { state: "on", last_result: { ...result, snapshot_state: "partial" } },
    { state: "on", last_result: { ...result, status: "not_checked" } as const },
  ]) {
    assert.notEqual(p.guardLabel(rule).tone, "pass");
  }
  for (const word of [null, "", "not_checked", "passed", "unknown"]) {
    assert.equal(p.outcomeLabel(word).tone, "unknown");
  }
  for (const word of ["stale", "partial", "unknown", ""]) assert.notEqual(p.scanLabel(word).tone, "pass");

  const scan = { freshness: "fresh" } as p.Scan;
  assert.equal(p.overall(0, false, [scan]).tone, "pass");
  assert.equal(p.overall(0, false, []).tone, "unknown");
  assert.equal(p.overall(0, true, [scan]).tone, "unknown");
  assert.equal(p.overall(0, false, [scan, { freshness: "partial" } as p.Scan]).tone, "unknown");
  assert.equal(p.overall(1, false, [scan]).tone, "warn");
  assert.equal(p.fixLabel({ state: "approved", trusted: false, merged_at: "2026-01-01" }).tone, "warn");
});

test("who can approve", () => {
  const fix = { state: "waiting", check_status: "pass", created_by: "a" } as const;
  const bob = { id: "b", role: "approver", members: 2 };
  assert.equal(p.approveBlock(fix, bob), "");
  assert.equal(p.approveBlock(fix, { id: "a", role: "owner", members: 1 }), "");
  assert.notEqual(p.approveBlock(fix, { ...bob, role: "viewer" }), "");
  assert.notEqual(p.approveBlock(fix, { ...bob, id: "a" }), "");
  assert.notEqual(p.approveBlock({ ...fix, check_status: "not_checked" }, bob), "");
  assert.notEqual(p.approveBlock({ ...fix, check_status: null }, bob), "");
  assert.notEqual(p.approveBlock({ ...fix, created_by: null }, bob), "");
  assert.notEqual(p.approveBlock({ ...fix, state: "expired" }, bob), "");
});

test("CSV, links and the address of the API", () => {
  for (const bad of ["=1+1", "+1", "-1", "@a", " =1", "\t=1", "\r=1"]) {
    assert.ok(p.csvCell(bad).startsWith(`"'`), bad);
  }
  assert.equal(p.csvCell(-5), '"-5"');
  assert.equal(p.csvCell('a "b"'), '"a ""b"""');
  assert.equal(p.safeHttpsUrl("javascript:alert(1)"), null);
  assert.equal(p.safeHttpsUrl("http://github.com/a"), null);
  assert.equal(p.safeApiUrl("http://127.0.0.1:8000/"), "http://127.0.0.1:8000");
  for (const bad of ["http://api.example.com", "https://a:b@example.com", "ftp://localhost", "x"]) {
    assert.equal(p.safeApiUrl(bad), null, bad);
  }
});

test("the map has users on the left and needs on the right", () => {
  const node = { kind: "aws", service: "ec2", resource_type: "x", aws_id: "", name: "" };
  const edge = { type: "uses", confidence: "confirmed" };
  const places = p.placeNodes(
    {
      center: "b",
      nodes: ["a", "b", "c"].map((key) => ({ ...node, key })),
      edges: [{ ...edge, from: "a", to: "b" }, { ...edge, from: "b", to: "c" }, { ...edge, from: "c", to: "a" }],
    },
    100,
    50
  );
  const x = Object.fromEntries(places.map((n) => [n.key, n.x]));
  assert.deepEqual(x, { a: 0, b: 100, c: 200 });
});

test("the project pages never make HTML from data and never store the token", () => {
  const root = new URL("..", import.meta.url);
  const files = ["app", "components", "lib"].flatMap((dir) =>
    readdirSync(new URL(dir, root), { recursive: true, encoding: "utf8" })
      .filter((f) => /\.tsx?$/.test(f) && !f.endsWith(".test.ts"))
      .map((f) => new URL(`${dir}/${f}`, root))
  );
  assert.ok(files.length > 15);
  for (const file of files) {
    assert.doesNotMatch(
      readFileSync(file, "utf8"),
      /dangerouslySetInnerHTML|innerHTML|localStorage|sessionStorage|document\.cookie/,
      file.pathname
    );
  }
});
