"use client";

import Link from "next/link";

import { useLoad, type PlatformContext } from "@/components/Platform";
import { callAll, isExample } from "@/lib/api";
import { readEmergencyFix } from "@/lib/web";

/** Emergency approvals that no second person looked at within 24 hours, for Administrators. */
export function Overdue({ c }: { c: PlatformContext }) {
  const owner = c.project.role === "owner" && !isExample;
  const { value } = useLoad(`overdue ${c.base}`, async (signal) =>
    owner ? callAll(`${c.base}/fixes`, readEmergencyFix, signal) : null
  );
  if (!owner || value.state === "loading") return null;
  if (value.state === "error") {
    return (
      <p className="notice notice-warn">
        It is not known if an emergency waits for its check. Read the page again.
      </p>
    );
  }
  const late = value.data?.items.filter((f) => f.emergency_review === "overdue") ?? [];
  const more = value.data?.more ?? false;
  if (late.length === 0 && !more) return null;
  return (
    <section className="card notice-warn" aria-label="Emergencies nobody has checked">
      <h2>Emergencies nobody has checked</h2>
      <p>
        These changes were approved by one person alone, more than 24 hours ago. Another person who
        may approve opens each one and says it was checked.
      </p>
      <ul>
        {late.map((f) => (
          <li key={f.id} className="break">
            <Link href={c.to("/fix", { id: f.id })}>{f.resource}</Link>: {f.emergency_reason}
          </li>
        ))}
      </ul>
      {more ? <p>There are older fixes that were not read here.</p> : null}
    </section>
  );
}
