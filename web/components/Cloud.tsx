"use client";

import { Choice, type PlatformContext } from "@/components/Platform";
import { CLOUDS, type Cloud } from "@/lib/platform";

/** The small text label of a cloud. */
export function CloudTag({ of }: { of: Cloud }) {
  return <span className="cloud-tag">{CLOUDS[of]}</span>;
}

/** The filter by cloud. The choice is in the address of the page, so a link keeps it. */
export function CloudChoice({
  c,
  reset = {},
}: {
  c: PlatformContext;
  reset?: Record<string, string>;
}) {
  return (
    <Choice
      label="Cloud"
      value={c.param("cloud")}
      options={[["", "All"], ...Object.entries(CLOUDS)]}
      onChange={(v) => c.setParams({ cloud: v, ...reset })}
    />
  );
}
