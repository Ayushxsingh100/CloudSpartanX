"use client";

import Link from "next/link";
import { useState } from "react";

import { Impact } from "@/components/Impact";
import {
  Badge,
  Choice,
  ExportButtons,
  Loaded,
  PlatformPage,
  useAction,
  useLoad,
  type PlatformContext,
} from "@/components/Platform";
import { call, callAll, callItems, isExample } from "@/lib/api";
import {
  approveBlock,
  canUpload,
  fixLabel,
  FIX_STATES,
  latestScans,
  outcomeLabel,
  plain,
  readFindingDetail,
  readFix,
  readMember,
  readScan,
  readServerCheck,
  ruleTitle,
  safeHttpsUrl,
  type Fix,
} from "@/lib/platform";
import { formatDate } from "@/lib/run";

type Member = ReturnType<typeof readMember>;

function nameOf(members: Member[], id: string | null): string {
  return members.find((m) => m.user_id === id)?.display_name ?? "a person who has left";
}

function Check({ c, run }: { c: PlatformContext; run: string }) {
  const url = `${c.base}/runs/${run}`;
  const { value } = useLoad(url, (signal) => call(url, readServerCheck, { signal }));
  return (
    <Loaded value={value}>
      {({ payload }) => (
        <>
          <ul>
            {payload.reasons.map((r) => (
              <li key={r}>{r}</li>
            ))}
            {payload.rules.map((r, n) => (
              <li key={n} className="break">
                {r.rule}: {outcomeLabel(r.outcome).word} ({r.pair})
              </li>
            ))}
          </ul>
          <h4>Not checked</h4>
          {payload.not_checked.length === 0 ? (
            <p>The check left nothing open in this code.</p>
          ) : (
            <ul>
              {payload.not_checked.map((n) => (
                <li key={n}>{n}</li>
              ))}
            </ul>
          )}
          {payload.existing_problems.length > 0 ? (
            <>
              <h4>Problems that were there before</h4>
              <ul>
                {payload.existing_problems.map((n) => (
                  <li key={n}>{n}</li>
                ))}
              </ul>
            </>
          ) : null}
          <h4>Cost</h4>
          {payload.cost === undefined ? (
            <p>Not known: this check is older than the cost estimate.</p>
          ) : payload.cost === null ? (
            <p>Nothing with a price changes in the code.</p>
          ) : (
            <p>
              {payload.cost.label} (prices of {payload.cost.price_date}). Not included:{" "}
              {payload.cost.excluded.join(", ")}.
            </p>
          )}
        </>
      )}
    </Loaded>
  );
}

/** The impact of the resource of the finding, in the newest scan of the same account. */
function FindingImpact({ c, id }: { c: PlatformContext; id: string }) {
  const url = `${c.base}/findings/${id}`;
  const { value } = useLoad(url, async (signal) => {
    const [finding, scans] = await Promise.all([
      call(url, readFindingDetail, { signal }),
      callAll(`${c.base}/snapshots`, readScan, signal),
    ]);
    const [, account, region] = finding.resource_key.split(":");
    const same = latestScans(scans.items).filter((s) => s.account_hash === account);
    const scan = same.find((s) => region === "global" || s.region === region);
    return { finding, scan };
  });
  return (
    <Loaded value={value}>
      {({ finding, scan }) => (
        <>
          <p>
            For the finding{" "}
            <Link href={c.to("/findings", { finding: id })}>{ruleTitle(finding.rule)}</Link>.
          </p>
          {scan ? (
            <Impact base={c.base} scan={scan.id} resource={finding.resource_key} />
          ) : (
            <p>Impact: unknown, there is no scan of this account and region.</p>
          )}
        </>
      )}
    </Loaded>
  );
}

function Decide({ c, fix, members, changed }: {
  c: PlatformContext;
  fix: Fix;
  members: Member[];
  changed: () => void;
}) {
  const [reason, setReason] = useState("");
  const action = useAction(() => {
    setReason("");
    changed();
  });
  const url = `${c.base}/fixes/${fix.id}`;
  const block = approveBlock(fix, { id: c.me.id, role: c.project.role, members: members.length });
  const decide = (decision: "approved" | "rejected") =>
    void action.run(() =>
      call(`${url}/decision`, readFix, {
        method: "POST",
        body: { decision, reason, version_hash: fix.version_hash },
      })
    );
  const mayMark = !fix.merged_at && !["rejected", "replaced"].includes(fix.state);
  return (
    <div className="no-print">
      {fix.state === "waiting" ? (
        <>
          <h4>Your decision</h4>
          {isExample ? <p className="muted">In the example, nobody can decide.</p> : null}
          {block && !isExample ? <p className="notice">{block}</p> : null}
          <label className="choice">
            Reason
            <input
              className="wide-input"
              maxLength={500}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
          </label>
          <div className="button-row">
            <button
              type="button"
              className="btn btn-primary"
              disabled={!c.writes || block !== "" || !reason.trim() || action.busy}
              onClick={() => decide("approved")}
            >
              Approve this version
            </button>
            <button
              type="button"
              className="btn btn-danger"
              disabled={!c.writes || !reason.trim() || action.busy}
              onClick={() => decide("rejected")}
            >
              Reject
            </button>
          </div>
        </>
      ) : null}
      {mayMark && canUpload(c.project.role) ? (
        <div className="button-row">
          <button
            type="button"
            className="btn"
            disabled={!c.uploads || action.busy}
            onClick={() =>
              void action.run(() => call(`${url}/merged`, readFix, { method: "POST" }))
            }
          >
            It is merged and applied
          </button>
        </div>
      ) : null}
      {action.problem}
    </div>
  );
}

function OneFix({ c, fix, members, changed }: {
  c: PlatformContext;
  fix: Fix;
  members: Member[];
  changed: () => void;
}) {
  const link = safeHttpsUrl(fix.pr_url);
  return (
    <section className="card" aria-label="One fix">
      <div className="row-between">
        <h2 className="break">{fix.resource}</h2>
        <button type="button" className="btn no-print" onClick={() => c.setParams({ fix: "" })}>
          Close
        </button>
      </div>
      <p>
        <Badge {...fixLabel(fix)} />{" "}
        {plain(fix.change_kind)}, by {nameOf(members, fix.created_by)}, {formatDate(fix.created_at)}
        {link ? (
          <>
            {" "}
            (
            <a href={link} target="_blank" rel="noopener noreferrer">
              pull request
            </a>
            )
          </>
        ) : null}
      </p>
      {fix.decided_at ? (
        <p>
          Decision by {nameOf(members, fix.approver_id)} on {formatDate(fix.decided_at)}:{" "}
          {fix.reason}
          {fix.note ? ` (${fix.note})` : ""}
          {fix.expires_at ? `. The approval counts until ${formatDate(fix.expires_at)}.` : ""}
        </p>
      ) : null}
      {fix.merged_at ? (
        <p>
          Merged {formatDate(fix.merged_at)}. Proof: {fix.trust_note || "none yet"}.
        </p>
      ) : null}
      <h3>
        The check: <Badge {...outcomeLabel(fix.check_status)} />
      </h3>
      {fix.check_run_id ? (
        <Check c={c} run={fix.check_run_id} />
      ) : (
        <p>The check of this change was deleted.</p>
      )}
      <h3>What it touches</h3>
      {fix.finding_id ? (
        <FindingImpact c={c} id={fix.finding_id} />
      ) : (
        <p>Unknown: this change belongs to no finding.</p>
      )}
      <h4>Version</h4>
      <p className="mono break">{fix.version_hash}</p>
      <p className="muted">
        A decision counts for exactly this version. The API stores no code, so read the change in
        the pull request.
      </p>
      <Decide c={c} fix={fix} members={members} changed={changed} />
    </section>
  );
}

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
                            href={c.to("/approvals", { fix: f.id, ...(state ? { state } : {}) })}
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
  return <PlatformPage title="Fixes and approvals">{(c) => <Fixes c={c} />}</PlatformPage>;
}
