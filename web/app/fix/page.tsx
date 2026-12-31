"use client";

import Link from "next/link";
import { useState } from "react";

import { OneFix } from "@/components/FixDetail";
import { Loaded, PlatformPage, useLoad, type PlatformContext } from "@/components/Platform";
import { Notes } from "@/components/Notes";
import { call, callAll, callItems } from "@/lib/api";
import { plain, readFix, readMember, shortKey } from "@/lib/platform";
import { formatDate } from "@/lib/run";
import { readFixPage } from "@/lib/web";

function More({ c, id }: { c: PlatformContext; id: string }) {
  const url = `${c.base}/fixes/${encodeURIComponent(id)}/page`;
  const { value } = useLoad(url, (signal) => call(url, readFixPage, { signal }));
  return (
    <Loaded value={value}>
      {(x) => (
        <>
          <section className="card">
            <h2>The exact change</h2>
            {x.changes === null ? (
              <p>Not known: this check kept no list of changes.</p>
            ) : x.changes.length === 0 ? (
              <p>No attribute of a resource changes.</p>
            ) : (
              <div className="table-wrap">
                <table className="run-table">
                  <thead>
                    <tr>
                      <th>Where</th>
                      <th>Before</th>
                      <th>After</th>
                    </tr>
                  </thead>
                  <tbody>
                    {x.changes.map((h) => (
                      <tr key={`${h.address} ${h.attribute}`}>
                        <td className="mono break">
                          {h.address}.{h.attribute}
                        </td>
                        <td className="mono break">{h.before ?? "not there"}</td>
                        <td className="mono break">{h.after ?? "not there"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
          <section className="card">
            <h2>What else is touched</h2>
            {x.impact === null ? (
              <p>Unknown: no scan shows the resource of this fix.</p>
            ) : (
              <>
                <p>
                  Impact: {plain(x.impact.impact_level)}.
                  {x.impact.complete ? "" : " Not everything was read."}
                </p>
                <ul>
                  {[...x.impact.direct, ...x.impact.indirect].map((u) => (
                    <li key={`${u.key} ${u.edge_type}`} className="break">
                      <Link href={c.to("/resource", { key: u.key })}>{shortKey(u.key)}</Link>
                    </li>
                  ))}
                </ul>
              </>
            )}
          </section>
          <section className="card">
            <h2>All decisions</h2>
            {x.asked_for_changes ? (
              <p className="break">
                {x.asked_for_changes.who} asked for changes: {x.asked_for_changes.comment}
              </p>
            ) : null}
            {x.passed_to ? <p>Passed on to {x.passed_to}, who is asked to decide.</p> : null}
            {x.decisions.length === 0 ? (
              <p>No data yet: nobody has approved it.</p>
            ) : (
              <ul>
                {x.decisions.map((d) => (
                  <li key={`${d.at} ${d.who}`} className="break">
                    {d.who}, {formatDate(d.at)}: {d.comment}
                    {d.ended ? " (no longer counts)" : ""}
                  </li>
                ))}
              </ul>
            )}
          </section>
          <section className="card">
            <h2>Proof</h2>
            {x.audit_chain === "broken" ? (
              <div className="notice notice-block" role="alert">
                The audit chain is broken. The history was changed outside the product.
              </div>
            ) : (
              <p>
                Audit chain:{" "}
                {x.audit_chain === "right" ? "right" : "not checked, your role may not read it"}.
              </p>
            )}
            <ol className="timeline plain-list">
              {x.timeline.map((t) => (
                <li key={`${t.at} ${t.what} ${t.who}`}>
                  <strong>{t.what}</strong>
                  <div className="muted">
                    {formatDate(t.at)}, {t.who}
                  </div>
                </li>
              ))}
            </ol>
          </section>
        </>
      )}
    </Loaded>
  );
}

function One({ c, id }: { c: PlatformContext; id: string }) {
  // Each action of the person reads the decisions and the proof again.
  const [round, setRound] = useState(0);
  const { value, again } = useLoad(`${c.base}/${id}`, async (signal) => {
    const [fixes, members] = await Promise.all([
      callAll(`${c.base}/fixes`, readFix, signal),
      callItems(`${c.base}/members`, readMember, signal),
    ]);
    return { fixes, members };
  });
  return (
    <Loaded value={value}>
      {({ fixes, members }) => {
        const fix = fixes.items.find((f) => f.id === id);
        if (!fix) return <p className="notice">This project has no such fix.</p>;
        return (
          <>
            <OneFix
              c={c}
              fix={fix}
              members={members}
              changed={() => {
                setRound((n) => n + 1);
                again();
              }}
            />
            <More key={round} c={c} id={id} />
            <Notes c={c} kind="fix" subject={id} />
          </>
        );
      }}
    </Loaded>
  );
}

function Page({ c }: { c: PlatformContext }) {
  const id = c.param("id");
  if (!id) {
    return (
      <p className="notice">
        No data yet: choose one in the <Link href={c.to("/approvals")}>list of fixes</Link>.
      </p>
    );
  }
  return <One key={id} c={c} id={id} />;
}

export default function FixPage() {
  return <PlatformPage title="Fix">{(c) => <Page c={c} />}</PlatformPage>;
}
