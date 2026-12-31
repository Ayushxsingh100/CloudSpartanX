"use client";

import Link from "next/link";
import { useState } from "react";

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
import { call, callAll } from "@/lib/api";
import {
  findingLabel,
  FINDING_STATES,
  isOpen,
  plain,
  readFinding,
  readFindingDetail,
  ruleTitle,
  scoreText,
  SEVERITIES,
  severityTone,
  shortKey,
} from "@/lib/platform";
import { formatDate } from "@/lib/run";
import { anything, nothing } from "@/lib/shape";

function Detail({ c, id, changed }: { c: PlatformContext; id: string; changed: () => void }) {
  const url = `${c.base}/findings/${encodeURIComponent(id)}`;
  const { value, again } = useLoad(url, (signal) => call(url, readFindingDetail, { signal }));
  const [reason, setReason] = useState("");
  const [until, setUntil] = useState("");
  const action = useAction(() => {
    setReason("");
    again();
    changed();
  });
  return (
    <section className="card" aria-label="One finding">
      <div className="row-between">
        <h2>Finding</h2>
        <button type="button" className="btn no-print" onClick={() => c.setParams({ finding: "" })}>
          Close
        </button>
      </div>
      <Loaded value={value}>
        {(f) => (
          <>
            <h3>{ruleTitle(f.rule)}</h3>
            <p>
              <Badge word={f.severity} tone={severityTone(f.severity)} />{" "}
              <Badge {...findingLabel(f.state)} />
            </p>
            <p className="break">
              {shortKey(f.resource_key)}
              <br />
              <span className="muted">{f.cause}</span>
            </p>
            <h4>Risk score: {scoreText(f)} of 100</h4>
            <ul>
              {f.risk_details.line_items.map((l) => (
                <li key={l.factor}>
                  {plain(l.factor.replace(":", ": "))}:{" "}
                  {l.unknown ? "unknown, so the score can be higher" : `+${l.points}`}
                </li>
              ))}
            </ul>
            <h4>History</h4>
            <ul>
              {f.events.map((e) => (
                <li key={e.id}>
                  {formatDate(e.created_at)}: {plain(e.event_type)}
                  {e.reason ? ` (${e.reason})` : ""}
                </li>
              ))}
            </ul>
            {f.accepted ? (
              <div className="notice">
                Accepted until {formatDate(f.accepted.expires_at)}: {f.accepted.reason}
                <div className="button-row no-print">
                  <button
                    type="button"
                    className="btn"
                    disabled={!c.triage || action.busy}
                    onClick={() =>
                      void action.run(() => call(`${url}/suppress`, nothing, { method: "DELETE" }))
                    }
                  >
                    End this now
                  </button>
                </div>
              </div>
            ) : isOpen(f) ? (
              <form
                className="no-print"
                onSubmit={(e) => {
                  e.preventDefault();
                  const body = { reason, expires_at: new Date(`${until}T23:59:59`).toISOString() };
                  void action.run(() => call(`${url}/suppress`, anything, { method: "POST", body }));
                }}
              >
                <h4>Accept it for some time</h4>
                <p className="muted">
                  It stays in the list and opens again by itself after the last day.
                  {c.triage ? "" : " Only an owner, approver or analyst can do this in a real project."}
                </p>
                <div className="filters">
                  <label className="choice">
                    Reason
                    <input
                      required
                      maxLength={500}
                      value={reason}
                      onChange={(e) => setReason(e.target.value)}
                    />
                  </label>
                  <label className="choice">
                    Last day
                    <input
                      type="date"
                      required
                      value={until}
                      onChange={(e) => setUntil(e.target.value)}
                    />
                  </label>
                  <button type="submit" className="btn" disabled={!c.triage || action.busy}>
                    Accept
                  </button>
                </div>
              </form>
            ) : null}
            {action.problem}
          </>
        )}
      </Loaded>
    </section>
  );
}

function Findings({ c }: { c: PlatformContext }) {
  const { value, again } = useLoad(c.base, (s) => callAll(`${c.base}/findings`, readFinding, s));
  const [state, severity] = [c.param("state") || "now", c.param("severity")];
  const chosen = c.param("finding");
  return (
    <>
      <div className="filters no-print">
        <Choice
          label="State"
          value={state}
          options={[
            ["now", "Open now"],
            ["all", "All"],
            ...FINDING_STATES.map((s) => [s, findingLabel(s).word] as const),
          ]}
          onChange={(v) => c.setParams({ state: v === "now" ? "" : v })}
        />
        <Choice
          label="Severity"
          value={severity}
          options={[["", "All"], ...SEVERITIES]}
          onChange={(v) => c.setParams({ severity: v })}
        />
      </div>
      {chosen ? <Detail key={chosen} c={c} id={chosen} changed={again} /> : null}
      <Loaded value={value}>
        {({ items, more }) => {
          const shown = items.filter(
            (f) =>
              (state === "all" || (state === "now" ? isOpen(f) : f.state === state)) &&
              (!severity || f.severity === severity)
          );
          return (
            <section className="card">
              <p>
                {shown.length} of {more ? "at least " : ""}
                {items.length} findings.
                {more ? " Only the 1000 with the highest risk are read here." : ""}
              </p>
              {shown.length === 0 ? (
                <p className="notice">
                  Nothing matches. This says nothing about parts that no scan has read.{" "}
                  <Link href={c.to("/dashboard")}>What was read?</Link>
                </p>
              ) : (
                <>
                  <ExportButtons
                    name="findings"
                    rows={[
                      ["Rule", "Severity", "State", "Score", "Resource", "Cause", "First seen"],
                      ...shown.map((f) => [
                        ruleTitle(f.rule),
                        f.severity,
                        findingLabel(f.state).word,
                        scoreText(f),
                        f.resource_key,
                        f.cause,
                        f.first_seen_at,
                      ]),
                    ]}
                  />
                  <div className="table-wrap">
                    <table className="run-table">
                      <thead>
                        <tr>
                          <th>Finding</th>
                          <th>Severity</th>
                          <th>State</th>
                          <th>Score</th>
                        </tr>
                      </thead>
                      <tbody>
                        {shown.map((f) => (
                          <tr key={f.id}>
                            <td>
                              <Link
                                href={c.to("/findings", {
                                  finding: f.id,
                                  ...(c.param("state") ? { state } : {}),
                                  ...(severity ? { severity } : {}),
                                })}
                              >
                                {ruleTitle(f.rule)}
                              </Link>
                              <div className="muted break">{shortKey(f.resource_key)}</div>
                            </td>
                            <td>
                              <Badge word={f.severity} tone={severityTone(f.severity)} />
                            </td>
                            <td>
                              <Badge {...findingLabel(f.state)} />
                            </td>
                            <td>{scoreText(f)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </>
              )}
            </section>
          );
        }}
      </Loaded>
    </>
  );
}

export default function FindingsPage() {
  return <PlatformPage title="Findings">{(c) => <Findings c={c} />}</PlatformPage>;
}
