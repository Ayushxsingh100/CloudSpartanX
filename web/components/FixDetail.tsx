"use client";

import Link from "next/link";
import { useState } from "react";

import { Impact } from "@/components/Impact";
import {
  Badge,
  Choice,
  Loaded,
  useAction,
  useLoad,
  type PlatformContext,
} from "@/components/Platform";
import { call, callAll, isExample } from "@/lib/api";
import {
  approveBlock,
  canUpload,
  canWrite,
  fixLabel,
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
import { anything } from "@/lib/shape";

export type Member = ReturnType<typeof readMember>;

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
  const [to, setTo] = useState("");
  const send = (step: string, body: Record<string, string>) =>
    void action.run(() =>
      call(`${url}/${step}`, anything, {
        method: "POST",
        body: { version_hash: fix.version_hash, ...body },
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
          {canWrite(c.project.role) ? (
            <>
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
            {c.writes ? (
              <>
                <button
                  type="button"
                  className="btn"
                  disabled={!reason.trim() || action.busy}
                  onClick={() => send("changes", { comment: reason })}
                >
                  Ask for changes
                </button>
                <button
                  type="button"
                  className="btn"
                  disabled={!reason.trim() || action.busy}
                  onClick={() => send("emergency", { reason })}
                >
                  Approve as emergency
                </button>
              </>
            ) : null}
          </div>
          {c.writes ? (
            <div className="filters">
              <Choice
                label="Pass on to"
                value={to}
                options={[
                  ["", "Choose a person"],
                  ...members
                    .filter((m) => m.user_id !== c.me.id && canWrite(m.role))
                    .map((m) => [m.user_id, m.display_name] as const),
                ]}
                onChange={setTo}
              />
              <button
                type="button"
                className="btn"
                disabled={!to || !reason.trim() || action.busy}
                onClick={() => send("pass", { user_id: to, comment: reason })}
              >
                Pass on
              </button>
            </div>
          ) : null}
            </>
          ) : null}
        </>
      ) : null}
      {fix.emergency_review === "done" ? (
        <p>Another person has checked this emergency.</p>
      ) : fix.emergency_review && fix.emergency_by === c.me.id ? (
        <p className="notice">Another person has to check this emergency.</p>
      ) : fix.emergency_review && ["owner", "approver"].includes(c.project.role) && !isExample ? (
        <div className="button-row">
          <button
            type="button"
            className="btn"
            disabled={action.busy}
            onClick={() =>
              void action.run(() => call(`${url}/review`, anything, { method: "POST" }))
            }
          >
            I have checked this emergency
          </button>
        </div>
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

export function OneFix({ c, fix, members, changed }: {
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
        {c.param("fix") ? (
          <button type="button" className="btn no-print" onClick={() => c.setParams({ fix: "" })}>
            Close
        </button>
        ) : null}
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
