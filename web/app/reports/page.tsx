"use client";

import { useState } from "react";

import { Choice, ExportButtons, Loaded, PlatformPage, useAction, useLoad, type PlatformContext } from "@/components/Platform";
import { call, isExample } from "@/lib/api";
import { canUpload, plain } from "@/lib/platform";
import { formatDate } from "@/lib/run";
import { anything, nothing } from "@/lib/shape";
import { readMonth, readReports } from "@/lib/web";

function Month({ c }: { c: PlatformContext }) {
  const month = c.param("month") || new Date(c.now).toISOString().slice(0, 7);
  const url = `${c.base}/reports/month?month=${month}`;
  const { value } = useLoad(url, (signal) => call(url, readMonth, { signal }));
  return (
    <section className="card">
      <h2>Report of {month}</h2>
      <label className="choice no-print">
        Month
        <input
          type="month"
          value={month}
          disabled={isExample}
          onChange={(e) => e.target.value && c.setParams({ month: e.target.value })}
        />
      </label>
      <Loaded value={value}>
        {(r) => {
          const rows: [string, string | number][] = [
            ["Scans", r.scans],
            ["New problems", r.new],
            ["Solved problems", r.solved],
            ["Problems that came back", r.returned],
            ["Open at the end", r.open_at_end],
            ["Fixes registered", r.fixes_registered],
            ["Fixes approved", r.fixes_approved],
            ["Fixes trusted", r.fixes_trusted],
            [
              "Cost in USD",
              r.money.cost_usd === null
                ? "unknown"
                : `${r.money.at_least ? "at least " : ""}${r.money.cost_usd}`,
            ],
            ["Days without a scan", r.missing_days.length],
          ];
          return (
            <>
              {r.scans === 0 ? <p>No data yet: there is no scan in this month.</p> : null}
              <dl className="meta-grid">
                {rows.map(([name, v]) => (
                  <div key={name}>
                    <dt>{name}</dt>
                    <dd>{v}</dd>
                  </div>
                ))}
              </dl>
              <ExportButtons name={`report-${month}`} rows={[["What", "Value"], ...rows]} />
            </>
          );
        }}
      </Loaded>
    </section>
  );
}

function Plans({ c }: { c: PlatformContext }) {
  const url = `${c.base}/reports`;
  const { value, again } = useLoad(url, (signal) => call(url, readReports, { signal }));
  const [every, setEvery] = useState("weekly");
  const [zone, setZone] = useState("UTC");
  const action = useAction(again);
  const may = canUpload(c.project.role) && !isExample;
  return (
    <section className="card">
      <h2>Planned reports</h2>
      <Loaded value={value}>
        {({ plans, items }) => (
          <>
            {plans.length === 0 ? <p>No data yet: there is no plan.</p> : null}
            <ul className="plain-list">
              {plans.map((p) => (
                <li key={p.id} className="row-between">
                  <span>
                    {plain(p.every)}, {p.timezone}
                  </span>
                  {may ? (
                    <button
                      type="button"
                      className="btn no-print"
                      onClick={() =>
                        void action.run(() =>
                          call(`${c.base}/report-plans/${p.id}`, nothing, { method: "DELETE" })
                        )
                      }
                    >
                      Remove plan
                    </button>
                  ) : null}
                </li>
              ))}
            </ul>
            <h3>Made reports</h3>
            {items.length === 0 ? (
              <p>No data yet: a report is made when a whole week or month has ended.</p>
            ) : (
              <ul>
                {items.map((r) => (
                  <li key={r.id}>
                    {plain(r.every)} from {formatDate(r.period_start)} to {formatDate(r.period_end)}:{" "}
                    {r.payload.new.length} new, {r.payload.solved.length} solved, cost{" "}
                    {r.payload.money.cost_usd === null
                      ? "unknown"
                      : `$${r.payload.money.cost_usd}`}
                  </li>
                ))}
              </ul>
            )}
          </>
        )}
      </Loaded>
      {may ? (
        <form
          className="filters no-print"
          onSubmit={(e) => {
            e.preventDefault();
            void action.run(() =>
              call(`${c.base}/report-plans`, anything, {
                method: "POST",
                body: { every, timezone: zone },
              })
            );
          }}
        >
          <Choice
            label="How often"
            value={every}
            options={[["weekly", "Weekly"], ["monthly", "Monthly"]]}
            onChange={setEvery}
          />
          <label className="choice">
            Time zone
            <input required value={zone} onChange={(e) => setZone(e.target.value)} />
          </label>
          <button type="submit" className="btn" disabled={action.busy}>
            Add plan
          </button>
        </form>
      ) : null}
      {action.problem}
    </section>
  );
}

export default function ReportsPage() {
  return (
    <PlatformPage title="Reports">
      {(c) => (
        <>
          <Month c={c} />
          <Plans c={c} />
        </>
      )}
    </PlatformPage>
  );
}
