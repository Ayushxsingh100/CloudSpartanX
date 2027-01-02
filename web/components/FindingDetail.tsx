"use client";

import { useState } from "react";

import { Badge, Loaded, useAction, useLoad, type PlatformContext } from "@/components/Platform";
import { call, isExample } from "@/lib/api";
import {
  findingLabel,
  isOpen,
  plain,
  readFindingDetail,
  ruleTitle,
  scoreText,
  severityTone,
  shortKey,
  cloudOf,
} from "@/lib/platform";
import { CloudTag } from "@/components/Cloud";
import { formatDate } from "@/lib/run";
import { anything, nothing } from "@/lib/shape";

export function FindingDetail({ c, id, changed }: { c: PlatformContext; id: string; changed: () => void }) {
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
        {c.param("finding") ? (
          <button type="button" className="btn no-print" onClick={() => c.setParams({ finding: "" })}>
            Close
        </button>
        ) : null}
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
              <CloudTag of={cloudOf(f.resource_key)} /> {shortKey(f.resource_key)}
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
                <div className="button-row no-print" hidden={!c.triage && !isExample}>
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
            ) : isOpen(f) && (c.triage || isExample) ? (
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
            {["open", "reopened"].includes(f.state) && c.triage ? (
              <div className="button-row no-print">
                <button
                  type="button"
                  className="btn"
                  disabled={action.busy}
                  onClick={() =>
                    void action.run(() =>
                      call(`${url}/acknowledge`, anything, { method: "POST" })
                    )
                  }
                >
                  I have seen it
                </button>
              </div>
            ) : null}
            {action.problem}
          </>
        )}
      </Loaded>
    </section>
  );
}
