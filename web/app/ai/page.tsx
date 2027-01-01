"use client";

import { useState } from "react";

import {
  Loaded,
  PlatformPage,
  useAction,
  useLoad,
  type PlatformContext,
} from "@/components/Platform";
import { call, isExample } from "@/lib/api";
import { anything } from "@/lib/shape";
import { readAiStatus } from "@/lib/web";

type Status = ReturnType<typeof readAiStatus>;
type Use = Status["used_today"];
type Limits = Status["day_limits"];

const WHOLE = "^[0-9]{1,7}$";
const MONEY = "^[0-9]{1,7}(\\.[0-9]{1,4})?$";

function Used({ used, limits }: { used: Use; limits: Limits }) {
  return (
    <p>
      Used today: {used.requests} of {limits.requests_per_day} requests, {used.tokens} of{" "}
      {limits.tokens_per_day} tokens,{" "}
      {used.usd === null
        ? `at least $${used.usd_known_part} (some prices are unknown)`
        : `$${used.usd}`}
      {limits.usd_per_day === null ? ", no money limit" : ` of $${limits.usd_per_day}`}.
    </p>
  );
}

function SetLimits({
  url,
  task,
  limits,
  again,
}: {
  url: string;
  task: string;
  limits: Limits;
  again: () => void;
}) {
  const own = limits.set_here;
  const [requests, setRequests] = useState(own ? String(limits.requests_per_day) : "");
  const [tokens, setTokens] = useState(own ? String(limits.tokens_per_day) : "");
  const [money, setMoney] = useState(own ? (limits.usd_per_day ?? "") : "");
  const action = useAction(again);
  const field = (
    label: string,
    value: string,
    set: (v: string) => void,
    pattern: string
  ) => (
    <label className="choice">
      {label}
      <input inputMode="decimal" pattern={pattern} value={value} onChange={(e) => set(e.target.value)} />
    </label>
  );
  return (
    <>
      <form
        className="filters"
        onSubmit={(e) => {
          e.preventDefault();
          void action.run(() =>
            call(`${url}/limits`, anything, {
              method: "PUT",
              body: {
                task,
                requests_per_day: requests === "" ? null : Number(requests),
                tokens_per_day: tokens === "" ? null : Number(tokens),
                usd_per_day: money === "" ? null : money,
              },
            })
          );
        }}
      >
        {field("Requests a day", requests, setRequests, WHOLE)}
        {field("Tokens a day", tokens, setTokens, WHOLE)}
        {field("Dollars a day", money, setMoney, MONEY)}
        <button type="submit" className="btn" disabled={action.busy}>
          Save limits
        </button>
      </form>
      {action.problem}
    </>
  );
}

function Switch({
  url,
  task,
  on,
  labels,
  again,
}: {
  url: string;
  task: string;
  on: boolean;
  labels: [string, string];
  again: () => void;
}) {
  const action = useAction(again);
  return (
    <>
      <button
        type="button"
        className="btn"
        disabled={action.busy}
        onClick={() =>
          void action.run(() =>
            call(`${url}/switch`, anything, { method: "PUT", body: { task, on: !on } })
          )
        }
      >
        {on ? labels[0] : labels[1]}
      </button>
      {action.problem}
    </>
  );
}

function Settings({ c }: { c: PlatformContext }) {
  const url = `${c.base}/ai`;
  const { value, again } = useLoad(url, (signal) => call(url, readAiStatus, { signal }));
  const owner = c.project.role === "owner";
  // The page is not emptied while it reads again.
  const [last, setLast] = useState<Status | null>(null);
  if (value.state === "ready" && value.data !== last) setLast(value.data);
  if (last === null) return <Loaded value={value}>{() => null}</Loaded>;
  return (
    <>
      <p className="notice">
        {last.model_on
          ? `A model is set: ${last.model}. AI only suggests. It changes nothing.`
          : "AI is off on this server. Everything works without it."}
        {owner ? "" : " Only an Administrator of the project changes these settings."}
      </p>
      <section className="card" aria-label="The whole project">
        <h2>The whole project</h2>
        <Used used={last.used_today} limits={last.day_limits} />
        {owner ? (
          <>
            <p className="muted">
              A limit here can only be stricter than the one of the server. Leave a field empty to
              use the limit of the server.
            </p>
            <SetLimits url={url} task="*" limits={last.day_limits} again={again} />
            <Switch
              url={url}
              task="*"
              on={!last.all_switched_off}
              labels={["Switch off all AI", "Switch AI on again"]}
              again={again}
            />
          </>
        ) : null}
      </section>
      {last.tasks.map((t) => (
        <div key={t.name} className="card" role="group" aria-label={t.title}>
          <h2>{t.title}</h2>
          <p>{t.switched_off || last.all_switched_off ? "Switched off." : "Switched on."}</p>
          <Used used={t.used_today} limits={t.day_limits} />
          {owner ? (
            <>
              <SetLimits url={url} task={t.name} limits={t.day_limits} again={again} />
              <Switch
                url={url}
                task={t.name}
                on={!t.switched_off}
                labels={["Switch off", "Switch on"]}
                again={again}
              />
            </>
          ) : null}
        </div>
      ))}
    </>
  );
}

export default function AiPage() {
  return (
    <PlatformPage title="AI settings">
      {(c) =>
        isExample ? (
          <p className="notice">The example has no data for this page.</p>
        ) : (
          <Settings key={c.project.id} c={c} />
        )
      }
    </PlatformPage>
  );
}
