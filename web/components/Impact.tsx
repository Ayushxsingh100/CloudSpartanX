"use client";

import { Loaded, useLoad } from "@/components/Platform";
import { call } from "@/lib/api";
import { plain, readImpact, shortKey } from "@/lib/platform";

/** Who uses this resource, and what nobody has looked at. */
export function Impact({ base, scan, resource }: { base: string; scan: string; resource: string }) {
  const url = `${base}/impact?snapshot_id=${scan}&resource=${encodeURIComponent(resource)}`;
  const { value } = useLoad(url, (signal) => call(url, readImpact, { signal }));
  return (
    <Loaded value={value}>
      {(i) => (
        <>
          <p>
            Impact of a change: <strong>{plain(i.impact_level)}</strong>
          </p>
          <ul>
            {[...i.direct, ...i.indirect].map((t) => (
              <li key={t.key} className="break">
                Used by {shortKey(t.key)}
              </li>
            ))}
            {i.unknown.map((t) => (
              <li key={t.key} className="break">
                Used by something the scan did not read: {shortKey(t.key)}
              </li>
            ))}
            {i.incomplete_reasons.map((r) => (
              <li key={r}>Not complete: {r}</li>
            ))}
            {i.truncated_reason ? <li>Not complete: {i.truncated_reason}</li> : null}
            {i.not_covered ? <li>No scan reads this: {i.not_covered}</li> : null}
          </ul>
        </>
      )}
    </Loaded>
  );
}
