"use client";

import Link from "next/link";
import { useState } from "react";

import { CloudTag } from "@/components/Cloud";
import {
  Badge,
  Choice,
  ExportButtons,
  Loaded,
  PlatformPage,
  useLoad,
  type PlatformContext,
} from "@/components/Platform";
import { ScanChoice } from "@/components/ScanChoice";
import { callAll } from "@/lib/api";
import {
  CLOUDS,
  cloudOf,
  findingLabel,
  isOpen,
  kindName,
  plain,
  readFinding,
  ruleTitle,
  type Finding,
  type Resource,
  type Scan,
} from "@/lib/platform";

function say(value: unknown): string {
  if (value === null) return "not known";
  return typeof value === "string" ? value : JSON.stringify(value);
}

/** AWS says its service first. Azure and Google Cloud have their own names for each kind. */
function kindOf(r: Resource): string {
  const cloud = cloudOf(r.resource_key);
  return cloud === "aws"
    ? `${r.service.toUpperCase()} ${plain(r.resource_type).toLowerCase()}`
    : kindName(cloud, r.service, r.resource_type);
}

function Table({
  c,
  scan,
  resources,
  more,
  findings,
}: {
  c: PlatformContext;
  scan: Scan;
  resources: Resource[];
  more: boolean;
  findings: Finding[];
}) {
  const [search, setSearch] = useState("");
  const service = c.param("service");
  const chosen = resources.find((r) => r.id === c.param("resource"));
  const words = search.toLowerCase();
  const shown = resources.filter(
    (r) =>
      (!service || r.service === service) &&
      `${r.name} ${r.aws_id} ${plain(r.resource_type)} ${r.service} ${kindOf(r)}`
        .toLowerCase()
        .includes(words)
  );
  const open = (r: Resource) =>
    findings.filter((f) => f.resource_key === r.resource_key && isOpen(f)).length;
  return (
    <>
      {chosen ? (
        <section className="card" aria-label="One resource">
          <div className="row-between">
            <h2 className="break">{chosen.name || chosen.aws_id}</h2>
            <button
              type="button"
              className="btn no-print"
              onClick={() => c.setParams({ resource: "" })}
            >
              Close
            </button>
          </div>
          <p>
            <CloudTag of={cloudOf(chosen.resource_key)} /> {kindOf(chosen)} in{" "}
            {chosen.region}.{" "}
            {chosen.resource_key === null ? null : (
              <Link href={c.to("/map", { scan: chosen.snapshot_id, resource: chosen.id })}>
                Show on the map
              </Link>
            )}
          </p>
          <h4>Findings</h4>
          {findings.some((f) => f.resource_key === chosen.resource_key) ? (
            <ul className="plain-list">
              {findings
                .filter((f) => f.resource_key === chosen.resource_key)
                .map((f) => (
                  <li key={f.id}>
                    <Badge {...findingLabel(f.state)} />{" "}
                    <Link href={c.to("/findings", { finding: f.id })}>{ruleTitle(f.rule)}</Link>
                  </li>
                ))}
            </ul>
          ) : (
            <p>None in what was checked.</p>
          )}
          <h4>What the scan read</h4>
          <dl className="meta-grid">
            {Object.entries(chosen.attributes).map(([k, v]) => (
              <div key={k}>
                <dt>{plain(k)}</dt>
                <dd>{say(v)}</dd>
              </div>
            ))}
          </dl>
        </section>
      ) : null}
      <div className="filters no-print">
        <label className="choice">
          Search
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Name, ID or kind"
          />
        </label>
        <Choice
          label="Service"
          value={service}
          options={[["", "All"], ...new Set(resources.map((r) => r.service).sort())]}
          onChange={(v) => c.setParams({ service: v })}
        />
      </div>
      <section className="card">
        <p>
          {shown.length} of {more ? "at least " : ""}
          {resources.length} resources.
          {more ? " Only the first 1000 are read here, and the search knows only these." : ""}
        </p>
        <ExportButtons
          name="resources"
          rows={[
            ["Name", "ID", "Service", "Kind", "Region", "Open findings", "Cloud"],
            ...shown.map((r) => [
              r.name,
              r.aws_id,
              r.service,
              r.resource_type,
              r.region,
              open(r),
              CLOUDS[cloudOf(r.resource_key)],
            ]),
          ]}
        />
        <div className="table-wrap">
          <table className="run-table">
            <thead>
              <tr>
                <th>Resource</th>
                <th>Kind</th>
                <th>Region</th>
                <th>Open findings</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((r) => (
                <tr key={r.id}>
                  <td>
                    <Link
                      className="break"
                      href={
                        r.resource_key === null
                          ? c.to("/resources", { scan: r.snapshot_id, resource: r.id })
                          : c.to("/resource", { key: r.resource_key })
                      }
                    >
                      {r.name || r.aws_id}
                    </Link>
                    {r.name && r.name !== r.aws_id ? (
                      <div className="muted break">{r.aws_id}</div>
                    ) : null}
                  </td>
                  <td>
                    <CloudTag of={cloudOf(r.resource_key)} /> {kindOf(r)}
                  </td>
                  <td>{r.region}</td>
                  <td>{open(r)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}

function Resources({ c }: { c: PlatformContext }) {
  const { value } = useLoad(c.base, (s) => callAll(`${c.base}/findings`, readFinding, s));
  return (
    <ScanChoice c={c} together>
      {(scan, resources, more) => (
        <Loaded value={value}>
          {(findings) => (
            <>
              {findings.more ? (
                <p className="notice notice-warn">
                  There are more findings than this page reads. The numbers can be too low.
                </p>
              ) : null}
              <Table {...{ c, scan, resources, more }} findings={findings.items} />
            </>
          )}
        </Loaded>
      )}
    </ScanChoice>
  );
}

export default function ResourcesPage() {
  return <PlatformPage title="Resources">{(c) => <Resources c={c} />}</PlatformPage>;
}
