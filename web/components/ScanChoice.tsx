"use client";

import type { ReactNode } from "react";

import { Badge, Choice, Loaded, useLoad, type PlatformContext } from "@/components/Platform";
import { callAll } from "@/lib/api";
import { ageText, readResource, readScan, scanLabel, type Resource, type Scan } from "@/lib/platform";
import { formatDate } from "@/lib/run";

/** Lets the person choose a scan, says how good it is, and loads its resources. */
export function ScanChoice({
  c,
  children,
}: {
  c: PlatformContext;
  children: (scan: Scan, resources: Resource[], more: boolean) => ReactNode;
}) {
  const { value } = useLoad(c.base, (signal) => callAll(`${c.base}/snapshots`, readScan, signal));
  return (
    <Loaded value={value}>
      {({ items }) => {
        const wanted = c.param("scan");
        const scan = wanted ? items.find((s) => s.id === wanted) : items[0];
        if (items.length === 0) {
          return (
            <p className="notice">
              There is no scan yet. Upload one with <code>cloudspartanx upload</code>.
            </p>
          );
        }
        if (!scan) return <p className="notice">This scan does not exist any more.</p>;
        return (
          <>
            <div className="filters">
              <Choice
                label="Scan"
                value={scan.id}
                options={items.map(
                  (s) => [s.id, `…${s.account_last4}, ${s.region}, ${formatDate(s.captured_at)}`] as const
                )}
                onChange={(id) => c.setParams({ scan: id, resource: "" })}
              />
              <span>
                <Badge {...scanLabel(scan.freshness)} />{" "}
                <span className="muted">{ageText(scan.captured_at, c.now)}</span>
              </span>
            </div>
            <Resources c={c} scan={scan}>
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
  children,
}: {
  c: PlatformContext;
  scan: Scan;
  children: (scan: Scan, resources: Resource[], more: boolean) => ReactNode;
}) {
  const url = `${c.base}/resources?snapshot_id=${scan.id}`;
  const { value } = useLoad(url, (signal) => callAll(url, readResource, signal));
  return <Loaded value={value}>{(all) => children(scan, all.items, all.more)}</Loaded>;
}
