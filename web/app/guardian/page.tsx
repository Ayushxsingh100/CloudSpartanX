"use client";

import Link from "next/link";

import { Badge, Loaded, PlatformPage, useLoad, type PlatformContext } from "@/components/Platform";
import { call } from "@/lib/api";
import { plain, severityTone, shortKey } from "@/lib/platform";
import { readGuardian } from "@/lib/web";

type Point = ReturnType<typeof readGuardian>["findings"][number];

function Points({ c, items }: { c: PlatformContext; items: Point[] }) {
  return (
    <ul className="plain-list">
      {items.map((p) => (
        <li key={`${p.check_id} ${p.resource_key}`} className="break">
          <Badge word={p.severity} tone={severityTone(p.severity)} /> <strong>{p.what}</strong>
          <div>{p.why}</div>
          <div className="muted">{p.what_to_do}</div>
          <Link href={c.to("/resource", { key: p.resource_key })}>{shortKey(p.resource_key)}</Link>
        </li>
      ))}
    </ul>
  );
}

function Guardian({ c }: { c: PlatformContext }) {
  const url = `${c.base}/guardian`;
  const { value } = useLoad(url, (signal) => call(url, readGuardian, { signal }));
  return (
    <Loaded value={value}>
      {(g) =>
        g.status === "no_data" ? (
          <p className="notice">No data yet: there is no scan to check.</p>
        ) : (
          <>
            <section className="card">
              <h2>Three points of the week</h2>
              {g.top_three.length === 0 ? (
                <p>No point was found in what was checked.</p>
              ) : (
                <Points c={c} items={g.top_three} />
              )}
              <p className="muted">{g.remaining_count} more points.</p>
            </section>
            <section className="card">
              <h2>Habits</h2>
              {!g.habits || g.habits.habits.length === 0 ? (
                <p>No data yet: no habit is seen.</p>
              ) : (
                <ul>
                  {g.habits.habits.map((h) => (
                    <li key={h.habit}>{plain(h.habit)}</li>
                  ))}
                </ul>
              )}
              {g.habits?.not_judged.map((n) => (
                <p key={n} className="muted">
                  Not judged: {n}
                </p>
              ))}
            </section>
            <section className="card">
              <h2>All checks that found something ({g.findings.length})</h2>
              <Points c={c} items={g.findings} />
            </section>
            {g.not_checked.length > 0 ? (
              <section className="card">
                <h2>Not checked</h2>
                <ul>
                  {g.not_checked.map((n) => (
                    <li key={n} className="break">
                      {n}
                    </li>
                  ))}
                </ul>
              </section>
            ) : null}
          </>
        )
      }
    </Loaded>
  );
}

export default function GuardianPage() {
  return <PlatformPage title="Guardian">{(c) => <Guardian c={c} />}</PlatformPage>;
}
