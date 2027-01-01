"use client";

import { Badge, Loaded, PlatformPage, useLoad, type PlatformContext } from "@/components/Platform";
import { call } from "@/lib/api";
import { ageText, plain, scanLabel, severityTone } from "@/lib/platform";
import { formatDate } from "@/lib/run";
import { readStatus } from "@/lib/web";

const PARTS: Record<string, string> = {
  api: "The API",
  database: "The database",
  background_jobs: "Checks in the background",
  messages: "Messages to other tools",
};

function Status({ c }: { c: PlatformContext }) {
  const url = `${c.base}/status`;
  const { value } = useLoad(url, (signal) => call(url, readStatus, { signal }));
  return (
    <Loaded value={value}>
      {(s) => (
        <>
          <section className="card">
            <h2>Parts</h2>
            <ul className="plain-list">
              {Object.entries(s.parts).map(([name, word]) => (
                <li key={name}>
                  <Badge word={word === "working" ? "Working" : "Delayed"} tone={word === "working" ? "pass" : "warn"} />{" "}
                  {PARTS[name] ?? plain(name)}
                </li>
              ))}
            </ul>
          </section>
          <section className="card">
            <h2>How fresh the data is</h2>
            {s.data.length === 0 ? (
              <p>No data yet: there is no scan.</p>
            ) : (
              <ul className="plain-list">
                {s.data.map((d) => (
                  <li key={`${d.region} ${d.captured_at}`}>
                    <Badge {...scanLabel(d.state)} /> {d.region}, {ageText(d.captured_at, c.now)}.
                  </li>
                ))}
              </ul>
            )}
          </section>
          <section className="card">
            <h2>Open alerts</h2>
            {s.approvals_stopped ? <p>An owner stopped approvals in this project.</p> : null}
            {s.alerts.length === 0 ? (
              <p>No open alert.</p>
            ) : (
              <ul className="plain-list">
                {s.alerts.map((a) => (
                  <li key={`${a.title} ${a.since}`} className="break">
                    <Badge word={a.severity} tone={severityTone(a.severity)} /> {a.title}, since{" "}
                    {formatDate(a.since)}
                  </li>
                ))}
              </ul>
            )}
          </section>
        </>
      )}
    </Loaded>
  );
}

export default function StatusPage() {
  return <PlatformPage title="Status">{(c) => <Status c={c} />}</PlatformPage>;
}
