"use client";

import Link from "next/link";
import { useState } from "react";

import { Badge, Loaded, PlatformPage, useAction, useLoad, type PlatformContext } from "@/components/Platform";
import { CloudTag } from "@/components/Cloud";
import { Overdue } from "@/components/Overdue";
import { call, callAll, callItems, isExample } from "@/lib/api";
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
  cloudOf,
  scanLabel,
  scoreText,
  SEVERITIES,
  severityTone,
  shortKey,
} from "@/lib/platform";
import { readGuardian, readMoney, readTiles } from "@/lib/web";

const NAMES: Record<string, string> = {
  severity: "Open problems by severity",
  scans: "Age of the scans",
  gaps: "What was not checked",
  fixes: "Fixes that wait",
  money: "Money this month",
  three: "Three points of the week",
  rules: "Guard rules",
  risk: "Highest risk",
};

function Choose({ c, saved, all, changed }: {
  c: PlatformContext;
  saved: string[];
  all: string[];
  changed: () => void;
}) {
  const action = useAction(changed);
  // The list of this panel changes at once, so a second click never works on an old order.
  const [tiles, setTiles] = useState(saved);
  const save = (next: string[]) =>
    void action.run(async () => {
      const body = { tiles: next };
      setTiles(
        (await call(`${c.base}/dashboard`, readTiles, { method: "PUT", body })).tiles
      );
    });
  const move = (i: number, step: number) => {
    const next = [...tiles];
    [next[i], next[i + step]] = [next[i + step], next[i]];
    save(next);
  };
  const off = all.filter((t) => !tiles.includes(t));
  return (
    <section className="card no-print" aria-label="Choose tiles">
      <h2>Your tiles</h2>
      <ul className="plain-list">
        {tiles.map((t, i) => (
          <li key={t} className="row-between">
            <span>{NAMES[t] ?? t}</span>
            <span className="button-row">
              <button type="button" className="btn" disabled={i === 0 || action.busy} onClick={() => move(i, -1)}>
                Up
              </button>
              <button type="button" className="btn" disabled={i === tiles.length - 1 || action.busy} onClick={() => move(i, 1)}>
                Down
              </button>
              <button type="button" className="btn" disabled={action.busy} onClick={() => save(tiles.filter((x) => x !== t))}>
                Remove
              </button>
            </span>
          </li>
        ))}
        {off.map((t) => (
          <li key={t} className="row-between">
            <span className="muted">{NAMES[t] ?? t}</span>
            <button type="button" className="btn" disabled={action.busy} onClick={() => save([...tiles, t])}>
              Add
            </button>
          </li>
        ))}
      </ul>
      {action.problem}
    </section>
  );
}

function Dashboard({ c }: { c: PlatformContext }) {
  const [choosing, setChoosing] = useState(false);
  const { value, again } = useLoad(c.base, async (signal) => {
    const [findings, scans, rules, fixes, money, guardian, own] = await Promise.all([
      callAll(`${c.base}/findings`, readFinding, signal),
      callAll(`${c.base}/snapshots`, readScan, signal),
      callItems(`${c.base}/guard/rules`, readGuardRule, signal),
      callAll(`${c.base}/fixes`, readFix, signal),
      call(`${c.base}/money`, readMoney, { signal }),
      call(`${c.base}/guardian`, readGuardian, { signal }),
      call(`${c.base}/dashboard`, readTiles, { signal }),
    ]);
    return { findings, scans: latestScans(scans.items), rules, fixes, money, guardian, own };
  });
  return (
    <Loaded value={value}>
      {({ findings, scans, rules, fixes, money, guardian, own }) => {
        const open = findings.items.filter(isOpen);
        const atLeast = (n: number, more: boolean) => `${more ? "at least " : ""}${n}`;
        const running = rules.filter((r) => r.state === "on");
        const broken = running.filter((r) => r.last_result?.status === "breach");
        const unsure = running.filter((r) => guardLabel(r).tone === "unknown");
        const waiting = fixes.items.filter((f) => f.state === "waiting");
        const gaps = scans.flatMap((s) =>
          Object.entries(s.coverage)
            .filter(([, v]) => v !== "complete")
            .map(([k]) => `${k} in ${s.region}`)
        );
        const tile: Record<string, React.ReactNode> = {
          severity: (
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
          ),
          scans: (
            <section className="card">
              <h2>Last scan</h2>
              {scans.length === 0 ? (
                <p>
                  No data yet: there is no scan, so nothing is known about your account. Upload one
                  with <code>cloudspartanx upload</code>.
                </p>
              ) : (
                <ul className="plain-list">
                  {scans.map((s) => (
                    <li key={s.id}>
                      <Badge {...scanLabel(s.freshness)} />{" "}
                      <Link href={c.to("/accounts")}>
                        Account …{s.account_last4}, {s.region}
                      </Link>
                      , {ageText(s.captured_at, c.now)}.
                    </li>
                  ))}
                </ul>
              )}
            </section>
          ),
          gaps: (
            <section className="card">
              <h2>What was not checked</h2>
              <p>
                <Link href={c.to("/accounts")}>
                  {scans.length === 0 ? "Everything: there is no scan." : `${gaps.length} reads are not complete`}
                </Link>
              </p>
              <div className="muted break">{gaps.join(", ")}</div>
            </section>
          ),
          fixes: (
            <section className="card">
              <h2>Fixes</h2>
              <p>
                <Link href={c.to("/approvals", { state: "waiting" })}>
                  {atLeast(waiting.length, fixes.more)} waiting for a decision
                </Link>
              </p>
            </section>
          ),
          money: (
            <section className="card">
              <h2>Money this month</h2>
              {money.forecast ? (
                <p>
                  <Link href={c.to("/money")}>${money.forecast.measured_usd} measured</Link>
                  {money.today ? `, now ${money.today.monthly_label}` : ""}
                </p>
              ) : (
                <p>
                  No data yet: <Link href={c.to("/money")}>nothing to price</Link>.
                </p>
              )}
            </section>
          ),
          three: (
            <section className="card">
              <h2>Three points of the week</h2>
              {guardian.top_three.length === 0 ? (
                <p>{guardian.status === "no_data" ? "No data yet." : "No point was found."}</p>
              ) : (
                <ul>
                  {guardian.top_three.map((p) => (
                    <li key={`${p.check_id} ${p.resource_key}`} className="break">
                      {p.what}
                    </li>
                  ))}
                </ul>
              )}
              <Link href={c.to("/guardian")}>Show all checks</Link>
            </section>
          ),
          rules: (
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
          ),
          risk:
            open.length === 0 ? null : (
              <section className="card">
                <h2>Highest risk</h2>
                <ul className="plain-list">
                  {open.slice(0, 5).map((f) => (
                    <li key={f.id}>
                      <Badge word={f.severity} tone={severityTone(f.severity)} />{" "}
                      <Link href={c.to("/finding", { id: f.id })}>{ruleTitle(f.rule)}</Link>, score{" "}
                      {scoreText(f)}
                      <div className="muted break">
                        <CloudTag of={cloudOf(f.resource_key)} /> {shortKey(f.resource_key)}
                      </div>
                    </li>
                  ))}
                </ul>
              </section>
            ),
        };
        return (
          <>
            <div className="row-between">
              <p>
                <Badge {...overall(open.length, findings.more, scans)} />
              </p>
              {isExample ? null : (
                <button type="button" className="btn no-print" onClick={() => setChoosing(!choosing)}>
                  {choosing ? "Done" : "Choose tiles"}
                </button>
              )}
            </div>
            {choosing ? <Choose c={c} saved={own.tiles} all={own.all} changed={again} /> : null}
            {own.tiles.map((t) => (
              <div key={t} data-tile={t}>
                {tile[t]}
              </div>
            ))}
          </>
        );
      }}
    </Loaded>
  );
}

export default function DashboardPage() {
  return (
    <PlatformPage title="Dashboard">
      {(c) => (
        <>
          <Overdue c={c} />
          <Dashboard c={c} />
        </>
      )}
    </PlatformPage>
  );
}
