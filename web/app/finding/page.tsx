"use client";

import Link from "next/link";
import { useState } from "react";

import { FindingDetail } from "@/components/FindingDetail";
import { Loaded, PlatformPage, useLoad, type PlatformContext } from "@/components/Platform";
import { Notes } from "@/components/Notes";
import { call } from "@/lib/api";
import { plain, safeHttpsUrl, shortKey } from "@/lib/platform";
import { formatDate } from "@/lib/run";
import { readFindingPage } from "@/lib/web";

const ACTIONS: Record<string, string> = {
  accept: "Accept it for some time (form above).",
  register_fix: "Register a fix on the page Jobs, or with the command `cloudspartanx approval request`.",
  decide_fix: "Approve or reject a registered fix.",
};

function More({ c, id }: { c: PlatformContext; id: string }) {
  const url = `${c.base}/findings/${encodeURIComponent(id)}/page`;
  const { value } = useLoad(url, (signal) => call(url, readFindingPage, { signal }));
  return (
    <Loaded value={value}>
      {(f) => (
        <>
          <section className="card">
            <h2>Explanation</h2>
            <p className="break">{f.explanation}</p>
            <p>
              <Link href={c.to("/resource", { key: f.resource_key })}>
                Open the resource {shortKey(f.resource_key)}
              </Link>
            </p>
          </section>
          <section className="card">
            <h2>Evidence</h2>
            {f.evidence === null ? (
              <p>No data yet: the newest scan does not have this resource.</p>
            ) : (
              <>
                <p>Read by the scan of {formatDate(f.evidence.captured_at)}.</p>
                <ul>
                  {Object.entries(f.evidence.reads).map(([read, state]) => (
                    <li key={read}>
                      {read}: {plain(state)}
                    </li>
                  ))}
                </ul>
                <pre className="code-block">{JSON.stringify(f.evidence.attributes, null, 2)}</pre>
              </>
            )}
          </section>
          <section className="card">
            <h2>Tickets</h2>
            {f.tickets.length === 0 ? (
              <p>No data yet: no ticket was made for this finding.</p>
            ) : (
              <ul>
                {f.tickets.map((t) => {
                  const link = safeHttpsUrl(t.url);
                  return (
                    <li key={`${t.name} ${t.external_id}`}>
                      {t.name}:{" "}
                      {link ? (
                        <a href={link} target="_blank" rel="noopener noreferrer">
                          {t.external_id}
                        </a>
                      ) : (
                        t.external_id
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
          </section>
          <section className="card">
            <h2>What you can do</h2>
            {f.fixes.length > 0 ? (
              <ul>
                {f.fixes.map((x) => (
                  <li key={x.id}>
                    <Link href={c.to("/fix", { id: x.id })}>Fix of {x.resource}</Link> ({x.state})
                  </li>
                ))}
              </ul>
            ) : null}
            {f.actions.length === 0 ? (
              <p>Your role can only look.</p>
            ) : (
              <ul>
                {f.actions.map((a) => (
                  <li key={a}>{ACTIONS[a] ?? plain(a)}</li>
                ))}
              </ul>
            )}
          </section>
        </>
      )}
    </Loaded>
  );
}

function One({ c }: { c: PlatformContext }) {
  // Each action of the person reads the history and the actions again.
  const [round, setRound] = useState(0);
  const id = c.param("id");
  if (!id) {
    return (
      <p className="notice">
        No data yet: choose one in the <Link href={c.to("/findings")}>list of findings</Link>.
      </p>
    );
  }
  return (
    <>
      <FindingDetail c={c} id={id} changed={() => setRound((n) => n + 1)} />
      <More key={round} c={c} id={id} />
      <Notes c={c} kind="finding" subject={id} />
    </>
  );
}

export default function FindingPage() {
  return <PlatformPage title="Finding">{(c) => <One c={c} />}</PlatformPage>;
}
