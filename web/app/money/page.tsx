"use client";

import { useState } from "react";

import { CloudChoice, CloudTag } from "@/components/Cloud";
import { Loaded, PlatformPage, useAction, useLoad, type PlatformContext } from "@/components/Platform";
import { call, isExample } from "@/lib/api";
import { CLOUDS, cloudOf, kindName, plain, type Cloud } from "@/lib/platform";
import { anything } from "@/lib/shape";
import { readMoney, readWhatIf, readWhy } from "@/lib/web";

function Why({ c }: { c: PlatformContext }) {
  const [days, setDays] = useState({ from: "", to: "", against: "", until: "" });
  const [answer, setAnswer] = useState<ReturnType<typeof readWhy> | null>(null);
  const action = useAction(() => undefined);
  const labels = { from: "From", to: "To", against: "Compared with from", until: "Compared to" };
  return (
    <section className="card">
      <h2>Why was it dearer?</h2>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          const query = new URLSearchParams(days).toString();
          void action.run(async () =>
            setAnswer(await call(`${c.base}/money/why?${query}`, readWhy))
          );
        }}
      >
        <div className="filters">
          {(["from", "to", "against", "until"] as const).map((k) => (
            <label key={k} className="choice">
              {labels[k]}
              <input
                type="date"
                required
                value={days[k]}
                onChange={(e) => setDays({ ...days, [k]: e.target.value })}
              />
            </label>
          ))}
          <button type="submit" className="btn" disabled={isExample || action.busy}>
            Explain
          </button>
        </div>
      </form>
      {action.problem}
      {answer ? (
        <>
          <p>
            ${answer.period_usd} against ${answer.against_usd}: difference ${answer.difference_usd}.
          </p>
          <ul>
            {Object.entries(answer.parts_usd).map(([part, usd]) => (
              <li key={part}>
                {plain(part)}: ${usd}
              </li>
            ))}
            <li>Not explained: ${answer.not_explained_usd}</li>
          </ul>
          {answer.largest_cause ? (
            <p>
              Largest cause: {plain(answer.largest_cause.cause)}, {answer.largest_cause.name}, $
              {answer.largest_cause.amount_usd}.
            </p>
          ) : null}
        </>
      ) : null}
    </section>
  );
}

function WhatIf({ c }: { c: PlatformContext }) {
  const url = `${c.base}/money/whatif`;
  const { value } = useLoad(url, (signal) => call(url, readWhatIf, { signal }));
  return (
    <section className="card">
      <h2>What if servers had to stop earlier?</h2>
      <Loaded value={value}>
        {(w) =>
          w.values.length === 0 ? (
            <p>No data yet: there is no guard rule about running hours.</p>
          ) : (
            <ul>
              {w.values.map((v) => (
                <li key={v.hours}>
                  {v.hours} hours: {v.alerts} alerts, ${v.saved_usd} saved
                </li>
              ))}
            </ul>
          )
        }
      </Loaded>
    </section>
  );
}

function Budget({ c, budget, zone, changed }: {
  c: PlatformContext;
  budget: string | null;
  zone: string;
  changed: () => void;
}) {
  const [usd, setUsd] = useState(budget ?? "");
  const action = useAction(changed);
  return (
    <section className="card">
      <h2>Budget</h2>
      <p>{budget === null ? "No budget is set." : `Budget: $${budget} a month.`}</p>
      {c.project.role === "owner" && !isExample ? (
        <form
          className="filters no-print"
          onSubmit={(e) => {
            e.preventDefault();
            const body = { budget_usd: usd || null, timezone: zone };
            void action.run(() =>
              call(`${c.base}/money/settings`, anything, { method: "PUT", body })
            );
          }}
        >
          <label className="choice">
            Budget in USD a month
            <input inputMode="decimal" value={usd} onChange={(e) => setUsd(e.target.value)} />
          </label>
          <button type="submit" className="btn" disabled={action.busy}>
            Save budget
          </button>
        </form>
      ) : null}
      {action.problem}
    </section>
  );
}

/** The kind of a priced thing, in the words of its cloud. The key names its service. */
function kindOf(key: string, type: string): string {
  const cloud = cloudOf(key);
  return cloud === "aws" ? plain(type) : kindName(cloud, key.split(":")[3] ?? "", type);
}

const least = (unsure: boolean) => (unsure ? "at least " : "");

/** The part of each cloud in a total. With a chosen cloud, only its part. */
function Parts<T>({
  parts,
  only,
  say,
}: {
  parts: Record<string, T>;
  only: string;
  say: (part: T) => string;
}) {
  return (
    <ul className="plain-list muted">
      {Object.entries(parts)
        .filter(([cloud]) => !only || cloud === only)
        .map(([cloud, part]) => (
        <li key={cloud}>
          {CLOUDS[cloud as Cloud] ?? cloud}: {say(part)}
        </li>
      ))}
    </ul>
  );
}

function Money({ c }: { c: PlatformContext }) {
  const url = `${c.base}/money`;
  const { value, again } = useLoad(url, (signal) => call(url, readMoney, { signal }));
  const cloud = c.param("cloud");
  const chosen = (key: string) => !cloud || cloudOf(key) === cloud;
  return (
    <Loaded value={value}>
      {(m) => (
        <>
          <div className="filters no-print">
            <CloudChoice c={c} />
            {cloud ? <span className="muted">The lists show one cloud. The totals are for all.</span> : null}
          </div>
          {m.today === null ? (
            <p className="notice">No data yet: there is no scan to price.</p>
          ) : (
            <section className="card">
              <h2>Today</h2>
              <p className="big">{m.today.monthly_label}</p>
              <p>
                ${m.today.daily_usd} a day, ${m.today.hourly_usd} an hour
                {m.today.at_least ? ", at least: not all prices or reads are known" : ""}.
              </p>
              <Parts
                parts={m.today.clouds}
                only={cloud}
                say={(p) => `${least(p.at_least)}$${p.monthly_usd} a month`}
              />
              <ul>
                {m.today.items
                  .filter((i) => chosen(i.key))
                  .map((i) => (
                    <li key={i.key} className="break">
                      <CloudTag of={cloudOf(i.key)} /> {i.name || i.key} (
                      {kindOf(i.key, i.resource_type)}): ${i.monthly_usd} a month
                    </li>
                  ))}
                {m.today.unknown
                  .filter((u) => chosen(u.key))
                  .map((u) => (
                    <li key={`${u.key} ${u.why}`} className="break">
                      <CloudTag of={cloudOf(u.key)} /> {u.name || u.key}: price unknown ({u.why})
                    </li>
                  ))}
              </ul>
              {m.today.not_read.length > 0 ? (
                <p className="muted break">Not read: {m.today.not_read.join(", ")}</p>
              ) : null}
            </section>
          )}
          {m.forecast ? (
            <section className="card">
              <h2>This month ({m.forecast.month})</h2>
              <p>
                Measured so far: {least(m.forecast.measured_at_least)}${m.forecast.measured_usd}.
              </p>
              <Parts
                parts={m.forecast.clouds}
                only={cloud}
                say={(p) => `${least(p.at_least)}$${p.measured_usd} so far`}
              />
              <p>
                {m.forecast.status === "ok"
                  ? `Forecast: $${m.forecast.middle_usd} (between $${m.forecast.low_usd} and $${m.forecast.high_usd}).`
                  : `Forecast: not enough data (${m.forecast.complete_days} complete days, 3 are needed).`}
              </p>
              {m.forecast.over_budget ? <p className="notice notice-block">Over the budget.</p> : null}
            </section>
          ) : null}
          <Budget c={c} budget={m.budget_usd} zone={m.timezone} changed={again} />
          {m.days && m.days.days.length > 0 ? (
            <section className="card">
              <h2>Each day</h2>
              <ul>
                {m.days.days.map((d) => (
                  <li key={d.day}>
                    {d.day}: ${d.cost_usd}
                    {d.complete ? "" : " (the day is not complete)"}
                    {Object.keys(d.clouds).length > 1 ? (
                      <Parts parts={d.clouds} only={cloud} say={(p) => `${least(p.at_least)}$${p.cost_usd}`} />
                    ) : null}
                  </li>
                ))}
              </ul>
            </section>
          ) : null}
          <Why c={c} />
          <WhatIf c={c} />
          {m.emergency ? (
            <section className="card">
              <h2>Emergency list</h2>
              <p>The dearest first. Nothing is run here: copy a command if you want it.</p>
              <ul className="plain-list">
                {m.emergency.resources.filter((r) => chosen(r.key)).map((r) => (
                  <li key={r.key} className="break">
                    <CloudTag of={cloudOf(r.key)} /> <strong>{r.name || r.key}</strong> (
                    {kindOf(r.key, r.resource_type)}, {r.region}):{" "}
                    {r.monthly_usd === null ? "price unknown" : `$${r.monthly_usd} a month`}.{" "}
                    {plain(r.safety_note)}.
                    {r.stop_command ? (
                      <>
                        <pre className="code-block">{r.stop_command}</pre>
                        <button
                          type="button"
                          className="btn no-print"
                          onClick={() => void navigator.clipboard.writeText(r.stop_command ?? "")}
                        >
                          Copy command
                        </button>
                      </>
                    ) : null}
                  </li>
                ))}
              </ul>
            </section>
          ) : null}
          <p className="muted">{m.note}</p>
        </>
      )}
    </Loaded>
  );
}

export default function MoneyPage() {
  return <PlatformPage title="Spending">{(c) => <Money c={c} />}</PlatformPage>;
}
