"use client";

import { useState } from "react";

import { Overdue } from "@/components/Overdue";
import {
  Choice,
  Loaded,
  PlatformPage,
  useAction,
  useLoad,
  type PlatformContext,
} from "@/components/Platform";
import { call, callItems, isExample } from "@/lib/api";
import { anything } from "@/lib/shape";
import { readAccount, readEnvironments, readRules } from "@/lib/web";

type Rules = ReturnType<typeof readRules>;
type Rule = Rules["rules"][string];
type Auto = Rules["automatic"][number];
type Window = Rule["frozen"][number];

const DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];
const put = (path: string, body: unknown) => call(path, anything, { method: "PUT", body });

/** A switch that is dangerous: it says what will happen and asks once more. */
function SwitchOn({
  label,
  warning,
  busy,
  run,
}: {
  label: string;
  warning: string;
  busy: boolean;
  run: () => void;
}) {
  const [asking, setAsking] = useState(false);
  if (!asking) {
    return (
      <button type="button" className="btn" disabled={busy} onClick={() => setAsking(true)}>
        {label}
      </button>
    );
  }
  return (
    <div className="notice notice-warn" role="alert">
      <p>
        <strong>Warning.</strong> {warning}
      </p>
      <div className="button-row">
        <button
          type="button"
          className="btn btn-danger"
          disabled={busy}
          onClick={() => {
            setAsking(false);
            run();
          }}
        >
          Yes, switch it on
        </button>
        <button type="button" className="btn" onClick={() => setAsking(false)}>
          No, leave it off
        </button>
      </div>
    </div>
  );
}

function Days({ value, onChange }: { value: string[]; onChange: (days: string[]) => void }) {
  return (
    <span className="filters">
      {DAYS.map((d) => (
        <label key={d}>
          <input
            type="checkbox"
            checked={value.includes(d)}
            onChange={(e) =>
              onChange(DAYS.filter((x) => (x === d ? e.target.checked : value.includes(x))))
            }
          />{" "}
          {d}
        </label>
      ))}
    </span>
  );
}

function Approvals({
  url,
  rule,
  owner,
  again,
}: {
  url: string;
  rule: Rule;
  owner: boolean;
  again: () => void;
}) {
  const [draft, setDraft] = useState(rule);
  const [saved, setSaved] = useState(false);
  const [window_, setWindow] = useState<Window>({
    days: [],
    from: "00:00",
    to: "00:00",
    timezone: "UTC",
  });
  const action = useAction(() => {
    setSaved(true);
    again();
  });
  const change = (part: Partial<Rule>) => {
    setSaved(false);
    setDraft({ ...draft, ...part });
  };
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        void action.run(() => put(url, draft));
      }}
    >
      <fieldset disabled={!owner}>
        <div className="filters">
          <Choice
            label="Approvals needed"
            value={String(draft.approvals)}
            options={["1", "2", "3"]}
            onChange={(v) => change({ approvals: Number(v) })}
          />
          {["approver", "owner"].map((role) => (
            <label key={role}>
              <input
                type="checkbox"
                checked={draft.roles.includes(role)}
                onChange={(e) =>
                  change({
                    roles: e.target.checked
                      ? [...draft.roles, role]
                      : draft.roles.filter((r) => r !== role),
                  })
                }
              />{" "}
              {role === "owner" ? "An Administrator may approve" : "An approver may approve"}
            </label>
          ))}
          <label>
            <input
              type="checkbox"
              checked={draft.fresh_scan}
              onChange={(e) => change({ fresh_scan: e.target.checked })}
            />{" "}
            Needs a scan of the last 24 hours
          </label>
        </div>
        <p>Times when nothing may be approved:</p>
        {draft.frozen.length === 0 ? <p className="muted">None.</p> : null}
        <ul className="plain-list">
          {draft.frozen.map((w, n) => (
            <li key={`${w.days.join()} ${w.from} ${w.to} ${w.timezone}`} className="row-between">
              <span>
                {w.days.join(", ")}: {w.from === w.to ? "all day" : `${w.from} to ${w.to}`},{" "}
                {w.timezone}
              </span>
              <button
                type="button"
                className="btn"
                onClick={() => change({ frozen: draft.frozen.filter((_, i) => i !== n) })}
              >
                Take out
              </button>
            </li>
          ))}
        </ul>
        <div className="filters">
          <Days value={window_.days} onChange={(days) => setWindow({ ...window_, days })} />
          {(
            [
              ["From", "from"],
              ["To", "to"],
              ["Time zone", "timezone"],
            ] as const
          ).map(([label, key]) => (
            <label key={key} className="choice">
              {label}
              <input
                value={window_[key]}
                onChange={(e) => setWindow({ ...window_, [key]: e.target.value })}
              />
            </label>
          ))}
          <button
            type="button"
            className="btn"
            disabled={window_.days.length === 0}
            onClick={() => change({ frozen: [...draft.frozen, window_] })}
          >
            Add frozen time
          </button>
        </div>
        <div className="button-row">
          <button
            type="submit"
            className="btn btn-primary"
            disabled={action.busy || draft.roles.length === 0}
          >
            Save rule
          </button>
        </div>
      </fieldset>
      {saved ? <p role="status">Saved.</p> : null}
      {action.problem}
    </form>
  );
}

function Automatic({
  url,
  auto,
  owner,
  again,
}: {
  url: string;
  auto: Auto | undefined;
  owner: boolean;
  again: () => void;
}) {
  const [kinds, setKinds] = useState<string[]>(auto?.kinds ?? []);
  const [limit, setLimit] = useState(String(auto?.daily_limit ?? 5));
  const action = useAction(again);
  const body = (enabled: boolean) => ({ enabled, kinds, daily_limit: Number(limit) });
  const whole = /^[0-9]+$/.test(limit) && Number(limit) >= 1 && Number(limit) <= 100;
  return (
    <>
      <h3>Automatic approval</h3>
      <p className="muted">
        It is {auto?.enabled ? "on" : "off"}. Only changes of tags or descriptions can ever be
        approved this way.
      </p>
      {owner ? (
        <>
          <div className="filters">
            {["tags", "description"].map((k) => (
              <label key={k}>
                <input
                  type="checkbox"
                  checked={kinds.includes(k)}
                  onChange={(e) =>
                    setKinds(e.target.checked ? [...kinds, k] : kinds.filter((x) => x !== k))
                  }
                />{" "}
                {k}
              </label>
            ))}
            <label className="choice">
              Most in one day
              <input inputMode="numeric" value={limit} onChange={(e) => setLimit(e.target.value)} />
            </label>
          </div>
          {auto?.enabled ? (
            <button
              type="button"
              className="btn"
              disabled={action.busy}
              onClick={() => void action.run(() => put(url, body(false)))}
            >
              Switch off automatic approval
            </button>
          ) : (
            <SwitchOn
              label="Switch on automatic approval"
              warning="Changes of this kind will be approved without any person looking at them."
              busy={action.busy || kinds.length === 0 || !whole}
              run={() => void action.run(() => put(url, body(true)))}
            />
          )}
          {kinds.length === 0 || !whole ? (
            <p className="muted">Choose a kind, and a number from 1 to 100.</p>
          ) : null}
        </>
      ) : null}
      {action.problem}
    </>
  );
}

function Emergency({ c, on, again }: { c: PlatformContext; on: boolean; again: () => void }) {
  const action = useAction(again);
  const url = `${c.base}/emergency`;
  return (
    <section className="card" aria-label="Emergency path">
      <h2>Emergency path</h2>
      <p>
        It is {on ? "on" : "off"}. It is for the rare case that a change cannot wait. Another person
        checks it within 24 hours.
      </p>
      {c.project.role !== "owner" ? null : on ? (
        <button
          type="button"
          className="btn"
          disabled={action.busy}
          onClick={() => void action.run(() => put(url, { enabled: false }))}
        >
          Switch off the emergency path
        </button>
      ) : (
        <SwitchOn
          label="Switch on the emergency path"
          warning="In an emergency one person alone can approve, whatever the rules below say."
          busy={action.busy}
          run={() => void action.run(() => put(url, { enabled: true }))}
        />
      )}
      {action.problem}
    </section>
  );
}

function Environments({ c }: { c: PlatformContext }) {
  const { value, again } = useLoad(`environments ${c.base}`, async (signal) => ({
    set: await call(`${c.base}/environments`, readEnvironments, { signal }),
    accounts: await callItems(`${c.base}/accounts`, readAccount, signal),
  }));
  const [saved, setSaved] = useState(false);
  const action = useAction(() => {
    setSaved(true);
    again();
  });
  return (
    <section className="card">
      <h2>Which account is which environment</h2>
      <p className="muted">
        The rules of an environment count for a fix of its account. An account that is not named
        counts as production.
      </p>
      <Loaded value={value}>
        {({ set, accounts }) => {
          const seen = new Map(accounts.map((a) => [a.account_hash, a.account_last4]));
          if (seen.size === 0) return <p>No scan yet, so no account is known.</p>;
          return (
            <div className="filters">
              {[...seen].map(([hash, last4]) => (
                <Choice
                  key={hash}
                  label={`Environment of the account ending ${last4}`}
                  value={set.accounts.find((a) => a.account_hash === hash)?.environment ?? ""}
                  options={[
                    ["", "not named (production)"],
                    ...set.environments.map((e) => [e, e] as const),
                  ]}
                  onChange={(environment) => {
                    if (!environment) return;
                    setSaved(false);
                    void action.run(() => put(`${c.base}/environments/${hash}`, { environment }));
                  }}
                />
              ))}
            </div>
          );
        }}
      </Loaded>
      {saved ? <p role="status">The environment is saved.</p> : null}
      {action.problem}
    </section>
  );
}

function RulesOfProject({ c }: { c: PlatformContext }) {
  const url = `${c.base}/approval-rules`;
  const { value, again } = useLoad(url, (signal) => call(url, readRules, { signal }));
  const owner = c.project.role === "owner";
  // The page is not emptied while it reads again, so a saved form keeps what it shows.
  const [last, setLast] = useState<Rules | null>(null);
  if (value.state === "ready" && value.data !== last) setLast(value.data);
  return (
    <>
      <Overdue c={c} />
      {owner ? null : (
        <p className="notice">Only an Administrator of the project changes these rules.</p>
      )}
      {owner ? <Environments c={c} /> : null}
      {last === null ? (
        <Loaded value={value}>{() => null}</Loaded>
      ) : (
        <>
          <Emergency c={c} on={last.emergency_path} again={again} />
          {["production", "staging", "test", "development"].map((env) => (
            <section key={env} className="card" aria-label={`Rules for ${env}`}>
              <h2>Rules for {env}</h2>
              <Approvals
                url={`${url}/${env}`}
                rule={last.rules[env]}
                owner={owner}
                again={again}
              />
              {env === "production" ? (
                <p className="muted">Every change here is looked at by a person.</p>
              ) : (
                <Automatic
                  url={`${c.base}/auto-approval/${env}`}
                  auto={last.automatic.find((a) => a.environment === env)}
                  owner={owner}
                  again={again}
                />
              )}
            </section>
          ))}
        </>
      )}
    </>
  );
}

export default function RulesPage() {
  return (
    <PlatformPage title="Approval rules">
      {(c) =>
        isExample ? (
          <p className="notice">The example has no data for this page.</p>
        ) : (
          <RulesOfProject key={c.project.id} c={c} />
        )
      }
    </PlatformPage>
  );
}
