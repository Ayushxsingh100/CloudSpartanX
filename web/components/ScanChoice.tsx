"use client";

import type { ReactNode } from "react";

import { CloudChoice } from "@/components/Cloud";
import { Badge, Choice, Loaded, useLoad, type PlatformContext } from "@/components/Platform";
import { callAll } from "@/lib/api";
import {
  ageText,
  CLOUDS,
  latestScans,
  readResource,
  readScan,
  scanLabel,
  type Resource,
  type Scan,
} from "@/lib/platform";
import { formatDate } from "@/lib/run";

/**
 * Lets the person choose a cloud and a scan, says how good it is, and loads its resources.
 * With `together`, scans of several clouds are shown as one list: the newest of each account.
 */
export function ScanChoice({
  c,
  together = false,
  children,
}: {
  c: PlatformContext;
  together?: boolean;
  children: (scan: Scan, resources: Resource[], more: boolean) => ReactNode;
}) {
  const { value } = useLoad(c.base, (signal) => callAll(`${c.base}/snapshots`, readScan, signal));
  return (
    <Loaded value={value}>
      {({ items: every }) => {
        const cloud = c.param("cloud");
        const items = every.filter((s) => !cloud || s.cloud === cloud);
        const newest = latestScans(items);
        const several = together && new Set(latestScans(every).map((s) => s.cloud)).size > 1;
        const wanted = c.param("scan");
        const all = several && (!wanted || wanted === "all");
        const scan = wanted && !all ? items.find((s) => s.id === wanted) : items[0];
        if (every.length === 0) {
          return (
            <p className="notice">
              There is no scan yet. Upload one with <code>cloudspartanx upload</code>.
            </p>
          );
        }
        const choice = <CloudChoice c={c} reset={{ scan: "", resource: "" }} />;
        if (items.length === 0) {
          return (
            <>
              <div className="filters">{choice}</div>
              <p className="notice">
                There is no scan of this cloud. That says nothing about what is in it.
              </p>
            </>
          );
        }
        if (!scan) return <p className="notice">This scan does not exist any more.</p>;
        const chosen = all ? newest : [scan];
        const options = items.map(
          (s) =>
            [
              s.id,
              `${CLOUDS[s.cloud]} …${s.account_last4}, ${s.region}, ${formatDate(s.captured_at)}`,
            ] as const
        );
        return (
          <>
            <div className="filters">
              {choice}
              <Choice
                label="Scan"
                value={all ? "all" : scan.id}
                options={several ? [["all", "Newest of each account"], ...options] : options}
                onChange={(id) => c.setParams({ scan: id, resource: "" })}
              />
              {chosen.map((s) => (
                <span key={s.id}>
                  {all ? `${CLOUDS[s.cloud]} …${s.account_last4}: ` : ""}
                  <Badge {...scanLabel(s.freshness)} />{" "}
                  <span className="muted">{ageText(s.captured_at, c.now)}</span>
                </span>
              ))}
            </div>
            <Resources key={chosen.map((s) => s.id).join()} c={c} scan={scan} scans={chosen}>
              {children}
            </Resources>
          </>
        );
      }}
    </Loaded>
  );
}

function Resources({
  c,
  scan,
  scans,
  children,
}: {
  c: PlatformContext;
  scan: Scan;
  scans: Scan[];
  children: (scan: Scan, resources: Resource[], more: boolean) => ReactNode;
}) {
  const urls = scans.map((s) => `${c.base}/resources?snapshot_id=${s.id}`);
  const { value } = useLoad(urls.join(), async (signal) => {
    const read = await Promise.all(urls.map((url) => callAll(url, readResource, signal)));
    return { items: read.flatMap((r) => r.items), more: read.some((r) => r.more) };
  });
  return <Loaded value={value}>{(all) => children(scan, all.items, all.more)}</Loaded>;
}
