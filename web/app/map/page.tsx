"use client";

import { useRouter } from "next/navigation";

import { CloudTag } from "@/components/Cloud";
import { Impact } from "@/components/Impact";
import {
  Choice,
  Loaded,
  PlatformPage,
  useLoad,
  type PlatformContext,
} from "@/components/Platform";
import { ScanChoice } from "@/components/ScanChoice";
import Link from "next/link";

import { call, isExample } from "@/lib/api";
import {
  cloudOf,
  kindName,
  placeNodes,
  plain,
  readGraph,
  shortKey,
  type Graph,
  type Resource,
  type Scan,
} from "@/lib/platform";

const [BOX_W, BOX_H, COL, ROW, PAD] = [190, 44, 260, 62, 16];
const MOST_DRAWN = 80;

function cut(text: string): string {
  return text.length > 27 ? `${text.slice(0, 26)}…` : text;
}

function Drawing({ graph, open }: { graph: Graph; open: (key: string) => string | null }) {
  const router = useRouter();
  const places = placeNodes(graph, COL, ROW);
  if (places.length > MOST_DRAWN) {
    return <p className="notice">This part is too large for a drawing. The list below shows it all.</p>;
  }
  const at = new Map(places.map((p) => [p.key, p]));
  const nodes = new Map(graph.nodes.map((n) => [n.key, n]));
  const width = Math.max(...places.map((p) => p.x)) + BOX_W + 4 * PAD; // room for a curve
  const height = Math.max(...places.map((p) => p.y)) + BOX_H + 2 * PAD;
  return (
    <div className="map-box">
      <svg
        width={width}
        height={height}
        viewBox={`${-PAD} ${-PAD} ${width} ${height}`}
        role="group"
        aria-label="Drawing of the connections. The list below says the same in words."
      >
        <defs>
          <marker id="arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto">
            <path d="M0 0 8 4 0 8z" fill="var(--muted)" />
          </marker>
        </defs>
        {graph.edges.map((e) => {
          const [a, b] = [at.get(e.from), at.get(e.to)];
          if (!a || !b) return null;
          const [x1, x2] =
            a.x < b.x ? [a.x + BOX_W, b.x] : a.x > b.x ? [a.x, b.x + BOX_W] : [a.x + BOX_W, b.x + BOX_W];
          const bend = a.x === b.x ? x1 + 35 : (x1 + x2) / 2;
          const [y1, y2] = [a.y + BOX_H / 2, b.y + BOX_H / 2];
          return (
            <path
              key={`${e.from} ${e.to} ${e.type}`}
              className={`map-line${isUnknown(graph, e) ? " unknown" : ""}`}
              d={`M${x1} ${y1} C${bend} ${y1} ${bend} ${y2} ${x2} ${y2}`}
              markerEnd="url(#arrow)"
            />
          );
        })}
        {places.map((p) => {
          const n = nodes.get(p.key);
          const target = p.key === graph.center ? null : open(p.key);
          const kind = p.key === graph.center ? " center" : n?.kind !== "aws" ? " unknown" : "";
          const title = n?.name || n?.aws_id || shortKey(p.key);
          const go = () => target && router.push(target);
          return (
            <g
              key={p.key}
              className={`map-node${kind}`}
              transform={`translate(${p.x} ${p.y})`}
              {...(target
                ? {
                    role: "link",
                    tabIndex: 0,
                    "aria-label": `Show ${title}`,
                    onClick: go,
                    onKeyDown: (e: React.KeyboardEvent) => e.key === "Enter" && go(),
                  }
                : {})}
            >
              <title>{shortKey(p.key)}</title>
              <rect width={BOX_W} height={BOX_H} rx="8" />
              <text x="10" y="18" fontWeight="700">
                {cut(title)}
              </text>
              <text x="10" y="35">
                {cut(n ? kindName(cloudOf(n.key), n.service, n.resource_type) : "Unknown")}
                {kind === " unknown" ? " (not read)" : ""}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}

function isUnknown(graph: Graph, edge: Graph["edges"][number]): boolean {
  const kind = (key: string) => graph.nodes.find((n) => n.key === key)?.kind;
  return edge.confidence !== "confirmed" || kind(edge.from) !== "aws" || kind(edge.to) !== "aws";
}

function Around({
  c,
  scan,
  center,
  resources,
}: {
  c: PlatformContext;
  scan: Scan;
  center: Resource;
  resources: Resource[];
}) {
  const depth = c.param("depth") === "2" ? "2" : "1";
  const key = encodeURIComponent(center.resource_key ?? "");
  const url = `${c.base}/graph?snapshot_id=${scan.id}&resource=${key}&depth=${depth}`;
  const { value } = useLoad(url, (signal) => call(url, readGraph, { signal }));
  const more: Record<string, string> = depth === "2" ? { depth } : {};
  const open = (k: string) => {
    const found = resources.find((r) => r.resource_key === k);
    return found ? c.to("/map", { scan: scan.id, resource: found.id, ...more }) : null;
  };
  const name = (k: string) => {
    const target = open(k);
    return target && k !== center.resource_key ? (
      <Link href={target}>{shortKey(k)}</Link>
    ) : (
      shortKey(k)
    );
  };
  return (
    <>
      <Loaded value={value}>
        {(graph) => (
          <section className="card stack-sm">
            <p>
              An arrow goes from a resource to what it needs. A dashed line or box was not read, so
              it is not certain.
            </p>
            <Drawing graph={graph} open={open} />
            <h2>The same as a list</h2>
            {graph.edges.length === 0 ? (
              <p>No connection in what was read. Other connections are possible.</p>
            ) : (
              <ul>
                {graph.edges.map((e) => (
                  <li key={`${e.from} ${e.to} ${e.type}`} className="break">
                    {name(e.from)}: {plain(e.type).toLowerCase()}: {name(e.to)}
                    {isUnknown(graph, e) ? <strong> (not certain)</strong> : null}
                  </li>
                ))}
              </ul>
            )}
          </section>
        )}
      </Loaded>
      <section className="card">
        <h2>Who uses it</h2>
        <Impact base={c.base} scan={scan.id} resource={center.resource_key ?? ""} />
      </section>
    </>
  );
}

function DependencyMap({ c }: { c: PlatformContext }) {
  return (
    <ScanChoice c={c}>
      {(scan, resources, more) => {
        const known = resources.filter((r) => r.resource_key !== null);
        const servers = ["instance", "db_instance", "function", "virtual_machine"];
        const center =
          known.find((r) => r.id === c.param("resource")) ??
          known.find((r) => servers.includes(r.resource_type)) ??
          known[0];
        if (!center) return <p className="notice">This scan has no resources.</p>;
        const sorted = [...known].sort((a, b) =>
          `${a.service} ${a.resource_type}`.localeCompare(`${b.service} ${b.resource_type}`)
        );
        return (
          <>
            <div className="filters no-print">
              <Choice
                label={more ? "Start with (first 1000)" : "Start with"}
                value={center.id}
                options={sorted.map(
                  (r) => {
                    const kind = kindName(cloudOf(r.resource_key), r.service, r.resource_type);
                    return [r.id, `${kind}: ${r.name || r.aws_id}`] as const;
                  }
                )}
                onChange={(id) => c.setParams({ scan: scan.id, resource: id })}
              />
              {isExample ? null : (
                <Choice
                  label="Steps"
                  value={c.param("depth") === "2" ? "2" : "1"}
                  options={["1", "2"]}
                  onChange={(v) => c.setParams({ depth: v === "2" ? v : "" })}
                />
              )}
            </div>
            <p>
              <CloudTag of={scan.cloud} /> account …{scan.account_last4}
            </p>
            <Around {...{ c, scan, center, resources }} />
          </>
        );
      }}
    </ScanChoice>
  );
}

export default function MapPage() {
  return <PlatformPage title="Dependency map">{(c) => <DependencyMap c={c} />}</PlatformPage>;
}
