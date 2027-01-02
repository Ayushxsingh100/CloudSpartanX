"use client";

import Link from "next/link";

import {
  Badge,
  Choice,
  ExportButtons,
  Loaded,
  PlatformPage,
  useLoad,
  type PlatformContext,
} from "@/components/Platform";
import { Overdue } from "@/components/Overdue";
import { OneFix } from "@/components/FixDetail";
import { callAll, callItems } from "@/lib/api";
import { fixLabel, FIX_STATES, outcomeLabel, plain, readFix, readMember } from "@/lib/platform";
import { formatDate } from "@/lib/run";

function Fixes({ c }: { c: PlatformContext }) {
  const { value, again } = useLoad(c.base, async (signal) => {
    const [fixes, members] = await Promise.all([
      callAll(`${c.base}/fixes`, readFix, signal),
      callItems(`${c.base}/members`, readMember, signal),
    ]);
    return { fixes, members };
  });
  const state = c.param("state");
  return (
    <Loaded value={value}>
      {({ fixes, members }) => {
        const chosen = fixes.items.find((f) => f.id === c.param("fix"));
        const shown = fixes.items.filter((f) => !state || f.state === state);
        if (fixes.items.length === 0) {
          return (
            <p className="notice">
              No fix is registered. Do it with <code>cloudspartanx approval request</code>.
            </p>
          );
        }
        return (
          <>
            {chosen ? (
              <OneFix key={chosen.id} c={c} fix={chosen} members={members} changed={again} />
            ) : null}
            <div className="filters no-print">
              <Choice
                label="State"
                value={state}
                options={[["", "All"], ...FIX_STATES.map((s) => [s, plain(s)] as const)]}
                onChange={(v) => c.setParams({ state: v })}
              />
            </div>
            <section className="card">
              <p>
                {shown.length} of {fixes.more ? "at least " : ""}
                {fixes.items.length} fixes. Nothing here changes your AWS account.
              </p>
              <ExportButtons
                name="fixes"
                rows={[
                  ["Resource", "Change", "State", "Check", "Registered", "Reason", "Version"],
                  ...shown.map((f) => [
                    f.resource,
                    f.change_kind,
                    fixLabel(f).word,
                    outcomeLabel(f.check_status).word,
                    f.created_at,
                    f.reason,
                    f.version_hash,
                  ]),
                ]}
              />
              <div className="table-wrap">
                <table className="run-table">
                  <thead>
                    <tr>
                      <th>Change</th>
                      <th>State</th>
                      <th>Check</th>
                      <th>Registered</th>
                    </tr>
                  </thead>
                  <tbody>
                    {shown.map((f) => (
                      <tr key={f.id}>
                        <td>
                          <Link
                            className="break"
                            href={c.to("/fix", { id: f.id })}
                          >
                            {f.resource}
                          </Link>
                          <div className="muted">{plain(f.change_kind)}</div>
                        </td>
                        <td>
                          <Badge {...fixLabel(f)} />
                        </td>
                        <td>
                          <Badge {...outcomeLabel(f.check_status)} />
                        </td>
                        <td>{formatDate(f.created_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          </>
        );
      }}
    </Loaded>
  );
}

export default function ApprovalsPage() {
  return (
    <PlatformPage title="Fixes and approvals">
      {(c) => (
        <>
          <Overdue c={c} />
          <Fixes c={c} />
        </>
      )}
    </PlatformPage>
  );
}
