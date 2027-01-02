"use client";

import Link from "next/link";

import { Badge, Loaded, PlatformPage, useLoad, type PlatformContext } from "@/components/Platform";
import { CloudTag } from "@/components/Cloud";
import { Notes } from "@/components/Notes";
import { call } from "@/lib/api";
import { cloudOf, findingLabel, kindName, plain, ruleTitle, shortKey } from "@/lib/platform";
import { formatDate } from "@/lib/run";
import { readResourcePage } from "@/lib/web";

function say(value: unknown): string {
  if (value === null) return "not known";
  return typeof value === "string" ? value : JSON.stringify(value);
}

function Values({ values }: { values: Record<string, unknown> }) {
  return (
    <dl className="meta-grid">
      {Object.entries(values).map(([k, v]) => (
        <div key={k}>
          <dt>{plain(k)}</dt>
          <dd className="break">{say(v)}</dd>
        </div>
      ))}
    </dl>
  );
}

function One({ c, id }: { c: PlatformContext; id: string }) {
  const url = `${c.base}/resource?key=${encodeURIComponent(id)}`;
  const { value } = useLoad(url, (signal) => call(url, readResourcePage, { signal }));
  return (
    <Loaded value={value}>
      {(r) => {
        const used = [...r.impact.direct, ...r.impact.indirect, ...r.impact.unknown];
        return (
          <>
            <section className="card">
              <h2 className="break">{r.name}</h2>
              <p>
                <CloudTag of={cloudOf(r.resource_key)} />{" "}
                {cloudOf(r.resource_key) === "aws"
                  ? `${r.service.toUpperCase()} ${plain(r.resource_type).toLowerCase()}`
                  : kindName(cloudOf(r.resource_key), r.service, r.resource_type)}{" "}
                in {r.region}. Last read {formatDate(r.captured_at)}.
              </p>
              {r.in_newest_scan ? null : (
                <p className="notice notice-warn">The newest scan of this region does not have it.</p>
              )}
              <p>
                <Link href={c.to("/map", { scan: r.snapshot_id })}>Show the map of this scan</Link>
              </p>
            </section>
            <section className="card">
              <h2>Settings</h2>
              <Values values={r.attributes} />
              <h3>Tags</h3>
              {r.tags === null ? (
                <p>Not known: the tags were not read.</p>
              ) : Object.keys(r.tags).length === 0 ? (
                <p>It has no tag of the kinds that are kept.</p>
              ) : (
                <Values values={r.tags} />
              )}
            </section>
            <section className="card">
              <h2>Problems</h2>
              {r.findings.length === 0 ? (
                <p>None in what was checked.</p>
              ) : (
                <ul className="plain-list">
                  {r.findings.map((f) => (
                    <li key={f.id}>
                      <Badge {...findingLabel(f.state)} />{" "}
                      <Link href={c.to("/finding", { id: f.id })}>{ruleTitle(f.rule)}</Link>
                    </li>
                  ))}
                </ul>
              )}
            </section>
            <section className="card">
              <h2>What depends on it</h2>
              <p>
                Impact: {plain(r.impact.impact_level)}.
                {r.impact.complete ? "" : " Not everything was read, so there can be more."}
              </p>
              {used.length === 0 ? (
                <p>Nothing was found in what was read.</p>
              ) : (
                <ul>
                  {used.map((u) => (
                    <li key={`${u.key} ${u.edge_type}`} className="break">
                      <Link href={c.to("/resource", { key: u.key })}>{shortKey(u.key)}</Link>:{" "}
                      {plain(u.edge_type).toLowerCase()}
                    </li>
                  ))}
                </ul>
              )}
            </section>
            <section className="card">
              <h2>Changes between scans</h2>
              {r.changes.length === 0 ? (
                <p>No data yet: no change was seen between the saved scans.</p>
              ) : (
                <ul>
                  {r.changes.map((h) => (
                    <li key={`${h.at} ${h.what}`} className="break">
                      {formatDate(h.at)}: {h.what}
                    </li>
                  ))}
                </ul>
              )}
            </section>
            <section className="card">
              <h2>Cost</h2>
              {r.cost.length === 0 ? (
                <p>No data yet: this kind of resource has no price of its own.</p>
              ) : (
                <ul>
                  {r.cost.map((line) => (
                    <li key={line.kind}>
                      {plain(line.kind)}:{" "}
                      {line.monthly_usd === null
                        ? `unknown (${line.why_unknown})`
                        : `$${line.monthly_usd} a month`}
                    </li>
                  ))}
                </ul>
              )}
            </section>
            <section className="card">
              <h2>Where it is in the code</h2>
              {r.code.length === 0 ? (
                <p>Not known: no registered fix names its place in the code.</p>
              ) : (
                <ul>
                  {r.code.map((x) => (
                    <li key={x.fix_id}>
                      <code className="break">{x.address}</code> (
                      <Link href={c.to("/fix", { id: x.fix_id })}>fix</Link>)
                    </li>
                  ))}
                </ul>
              )}
            </section>
            <Notes c={c} kind="resource" subject={r.resource_key} />
          </>
        );
      }}
    </Loaded>
  );
}

function Page({ c }: { c: PlatformContext }) {
  const id = c.param("key");
  if (!id) {
    return (
      <p className="notice">
        No data yet: choose one in the <Link href={c.to("/resources")}>list of resources</Link>.
      </p>
    );
  }
  return <One key={id} c={c} id={id} />;
}

export default function ResourcePage() {
  return <PlatformPage title="Resource">{(c) => <Page c={c} />}</PlatformPage>;
}
