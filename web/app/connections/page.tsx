"use client";

import { useState } from "react";

import {
  Choice,
  Loaded,
  PlatformPage,
  useAction,
  useLoad,
  type PlatformContext,
} from "@/components/Platform";
import { call, callItems, isExample } from "@/lib/api";
import { plain } from "@/lib/platform";
import { formatDate } from "@/lib/run";
import { anything, nothing } from "@/lib/shape";
import { readConnection, readDelivery } from "@/lib/web";

type Connection = ReturnType<typeof readConnection>;

/** The settings that each kind of connection needs. */
const NEEDS: Record<string, string[]> = {
  slack: [],
  webhook: ["url"],
  siem: ["url"],
  jira: ["base_url", "project_key"],
  github_issues: ["repository"],
  github_events: ["repository"],
  findings_import: [],
};

function Messages({ url }: { url: string }) {
  const { value } = useLoad(url, (signal) => callItems(url, readDelivery, signal));
  return (
    <Loaded value={value}>
      {(items) =>
        items.length === 0 ? (
          <p>No data yet: nothing was sent.</p>
        ) : (
          <ul>
            {items.map((d) => (
              <li key={d.id} className="break">
                {formatDate(d.created_at)}: {d.news}, {plain(d.status)}
                {d.error ? ` (${d.error})` : ""}
              </li>
            ))}
          </ul>
        )
      }
    </Loaded>
  );
}

function One({ c, item, changed }: { c: PlatformContext; item: Connection; changed: () => void }) {
  const url = `${c.base}/connections/${item.id}`;
  const [shown, setShown] = useState(false);
  const action = useAction(changed);
  const post = (step: string) =>
    void action.run(() => call(`${url}/${step}`, anything, { method: "POST" }));
  return (
    <section className="card" aria-label={item.name}>
      <h2 className="break">{item.name}</h2>
      <p>
        {plain(item.kind)}: {plain(item.state)}
        {item.reason ? ` (${item.reason})` : ""}
        {item.test_waiting ? ". A test waits for the sender." : ""}
        {item.test_passed === null ? "" : item.test_passed ? ". Test passed." : ". Test failed."}
      </p>
      {item.secret_variable ? (
        <p>
          The secret is read by the sender from <code className="break">{item.secret_variable}</code>.
        </p>
      ) : null}
      <div className="button-row no-print">
        {isExample ? null : (
          <>
            <button type="button" className="btn" onClick={() => post("test")}>
              Test
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => post(item.state === "paused" ? "resume" : "pause")}
            >
              {item.state === "paused" ? "Resume" : "Pause"}
            </button>
            <button
              type="button"
              className="btn btn-danger"
              onClick={() => void action.run(() => call(url, nothing, { method: "DELETE" }))}
            >
              Remove
            </button>
          </>
        )}
        <button type="button" className="btn" onClick={() => setShown(!shown)}>
          {shown ? "Hide last messages" : "Show last messages"}
        </button>
        <button type="button" className="btn" onClick={changed}>
          Read again
        </button>
      </div>
      {shown ? <Messages url={`${url}/deliveries`} /> : null}
      {action.problem}
    </section>
  );
}

function New({ c, changed }: { c: PlatformContext; changed: () => void }) {
  const [kind, setKind] = useState("webhook");
  const [name, setName] = useState("");
  const [settings, setSettings] = useState<Record<string, string>>({});
  const action = useAction(() => {
    setName("");
    setSettings({});
    changed();
  });
  return (
    <form
      className="card no-print"
      onSubmit={(e) => {
        e.preventDefault();
        const chosen = Object.fromEntries(NEEDS[kind].map((k) => [k, settings[k] ?? ""]));
        void action.run(() =>
          call(`${c.base}/connections`, anything, {
            method: "POST",
            body: { kind, name, settings: chosen },
          })
        );
      }}
    >
      <h2>New connection</h2>
      <div className="filters">
        <Choice
          label="Kind"
          value={kind}
          options={Object.keys(NEEDS).map((k) => [k, plain(k)] as const)}
          onChange={setKind}
        />
        <label className="choice">
          Name
          <input required maxLength={120} value={name} onChange={(e) => setName(e.target.value)} />
        </label>
        {NEEDS[kind].map((k) => (
          <label key={k} className="choice">
            {plain(k)}
            <input
              required
              value={settings[k] ?? ""}
              onChange={(e) => setSettings({ ...settings, [k]: e.target.value })}
            />
          </label>
        ))}
        <button type="submit" className="btn btn-primary" disabled={action.busy}>
          Make connection
        </button>
      </div>
      {action.problem}
    </form>
  );
}

function Connections({ c }: { c: PlatformContext }) {
  const owner = c.project.role === "owner";
  const { value, again } = useLoad(c.base, async (s) =>
    owner ? callItems(`${c.base}/connections`, readConnection, s) : []
  );
  if (!owner) {
    return <p className="notice">Only an Administrator of the project sees its connections.</p>;
  }
  return (
    <>
      {isExample ? null : <New c={c} changed={again} />}
      <Loaded value={value}>
        {(items) =>
          items.length === 0 ? (
            <p className="notice">No data yet: there is no connection.</p>
          ) : (
            items.map((item) => <One key={item.id} c={c} item={item} changed={again} />)
          )
        }
      </Loaded>
    </>
  );
}

export default function ConnectionsPage() {
  return <PlatformPage title="Connections">{(c) => <Connections c={c} />}</PlatformPage>;
}
