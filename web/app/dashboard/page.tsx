"use client";

import Link from "next/link";

import { Badge, Loaded, PlatformPage, useLoad, type PlatformContext } from "@/components/Platform";
import { callAll, callItems } from "@/lib/api";
import {
  ageText,
  guardLabel,
  isOpen,
  latestScans,
  overall,
  readFinding,
  readFix,
  readGuardRule,
  readScan,
  ruleTitle,
  scanLabel,
  scoreText,
  SEVERITIES,
  severityTone,
  shortKey,
} from "@/lib/platform";

function Dashboard({ c }: { c: PlatformContext }) {
  const { value } = useLoad(c.base, async (signal) => {
    const [findings, scans, rules, fixes] = await Promise.all([
      callAll(`${c.base}/findings`, readFinding, signal),
      callAll(`${c.base}/snapshots`, readScan, signal),
      callItems(`${c.base}/guard/rules`, readGuardRule, signal),
      callAll(`${c.base}/fixes`, readFix, signal),
    ]);
    return { findings, scans: latestScans(scans.items), rules, fixes };
  });
  return (
    <Loaded value={value}>
      {({ findings, scans, rules, fixes }) => {
        const open = findings.items.filter(isOpen);
        const atLeast = (n: number, more: boolean) => `${more ? "at least " : ""}${n}`;
        const running = rules.filter((r) => r.state === "on");
        const broken = running.filter((r) => r.last_result?.status === "breach");
        const unsure = running.filter((r) => guardLabel(r).tone === "unknown");
        const waiting = fixes.items.filter((f) => f.state === "waiting");
        return (
          <>
            <p>
              <Badge {...overall(open.length, findings.more, scans)} />
            </p>
            <div className="tiles">
              {SEVERITIES.map((s) => (
                <Link
                  key={s}
                  className="card"
                  href={c.to("/findings", { severity: s })}
                  style={{ color: "inherit", textDecoration: "none" }}
                >
                  <Badge word={s} tone={severityTone(s)} />
                  <p className="big">
                    {atLeast(open.filter((f) => f.severity === s).length, findings.more)}
                  </p>
                  <span className="muted">open findings</span>
                </Link>
              ))}
            </div>
            <section className="card">
              <h2>Last scan</h2>
              {scans.length === 0 ? (
                <p>
                  There is no scan yet, so nothing is known about your account. Upload one with{" "}
                  <code>cloudspartanx upload</code>.
                </p>
              ) : (
                <ul className="plain-list">
                  {scans.map((s) => {
                    const bad = Object.entries(s.coverage).filter(([, v]) => v !== "complete");
                    return (
                      <li key={s.id}>
                        <Badge {...scanLabel(s.freshness)} /> Account …{s.account_last4}, {s.region},{" "}
                        {ageText(s.captured_at, c.now)}. {Object.keys(s.coverage).length - bad.length}{" "}
                        of {Object.keys(s.coverage).length} reads are complete.
                        {bad.length > 0 ? (
                          <div className="muted">Not checked: {bad.map(([k]) => k).join(", ")}</div>
                        ) : null}
                      </li>
                    );
                  })}
                </ul>
              )}
            </section>
            <div className="tiles">
              <section className="card">
                <h2>Guard rules</h2>
                <p>
                  {running.length === 0
                    ? "No rule is switched on."
                    : `${broken.length} of ${running.length} running rules are broken.`}
                  {unsure.length > 0 ? ` ${unsure.length} not checked.` : ""}
                </p>
                <Link href={c.to("/guard")}>Show rules</Link>
              </section>
              <section className="card">
                <h2>Fixes</h2>
                <p>
                  {waiting.length === 0
                    ? "No fix waits for a decision."
                    : `${atLeast(waiting.length, fixes.more)} waiting for a decision.`}
                </p>
                <Link href={c.to("/approvals")}>Show fixes</Link>
              </section>
            </div>
            {open.length > 0 ? (
              <section className="card">
                <h2>Highest risk</h2>
                <ul className="plain-list">
                  {open.slice(0, 5).map((f) => (
                    <li key={f.id}>
                      <Badge word={f.severity} tone={severityTone(f.severity)} />{" "}
                      <Link href={c.to("/findings", { finding: f.id })}>{ruleTitle(f.rule)}</Link>,
                      score {scoreText(f)}
                      <div className="muted break">{shortKey(f.resource_key)}</div>
                    </li>
                  ))}
                </ul>
              </section>
            ) : null}
          </>
        );
      }}
    </Loaded>
  );
}

export default function DashboardPage() {
  return <PlatformPage title="Dashboard">{(c) => <Dashboard c={c} />}</PlatformPage>;
}
