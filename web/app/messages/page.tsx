"use client";

import Link from "next/link";

import { Choice, Loaded, PlatformPage, useAction, useLoad, type PlatformContext } from "@/components/Platform";
import { call, isExample } from "@/lib/api";
import { plain } from "@/lib/platform";
import { formatDate } from "@/lib/run";
import { anything } from "@/lib/shape";
import { readMessages } from "@/lib/web";

type Message = ReturnType<typeof readMessages>["items"][number];

function target(m: Message): string {
  const page = m.kind === "finding" ? "/finding" : m.kind === "fix" ? "/fix" : "/jobs";
  const more: Record<string, string> = m.kind === "job" ? {} : { id: m.target };
  return `${page}?${new URLSearchParams({ project: m.project_id, ...more })}`;
}

function Messages({ c }: { c: PlatformContext }) {
  const { value, again } = useLoad("messages", (signal) =>
    call("/v1/messages", readMessages, { signal })
  );
  const action = useAction(again);
  const [kind, state] = [c.param("kind"), c.param("state")];
  const mark = (ids: string[], read: boolean) =>
    void action.run(() =>
      call("/v1/messages/read", anything, { method: "POST", body: { ids, read } })
    );
  return (
    <Loaded value={value}>
      {({ items, unread }) => {
        const shown = items.filter(
          (m) => (!kind || m.kind === kind) && (!state || m.read === (state === "read"))
        );
        const fresh = shown.filter((m) => !m.read).map((m) => m.id);
        return (
          <>
            <div className="filters no-print">
              <Choice
                label="About"
                value={kind}
                options={[["", "Everything"], ["finding", "Findings"], ["fix", "Fixes"], ["job", "Jobs"]]} // prettier-ignore
                onChange={(v) => c.setParams({ kind: v })}
              />
              <Choice
                label="Read or unread"
                value={state}
                options={[["", "All"], ["unread", "Unread"], ["read", "Read"]]}
                onChange={(v) => c.setParams({ state: v })}
              />
              {isExample || fresh.length === 0 ? null : (
                <button type="button" className="btn" onClick={() => mark(fresh, true)}>
                  Mark these as read
                </button>
              )}
            </div>
            {action.problem}
            <section className="card">
              <p>{unread} unread.</p>
              {shown.length === 0 ? (
                <p>No data yet: there is no message here.</p>
              ) : (
                <ul className="plain-list">
                  {shown.map((m) => (
                    <li key={m.id} className="row-between">
                      <span className="break">
                        {m.read ? null : <strong>New. </strong>}
                        <Link href={target(m)}>{plain(m.text)}</Link>
                        <div className="muted">
                          {m.project}, {formatDate(m.at)}
                        </div>
                      </span>
                      {isExample ? null : (
                        <button type="button" className="btn" onClick={() => mark([m.id], !m.read)}>
                          {m.read ? "Mark unread" : "Mark read"}
                        </button>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </section>
          </>
        );
      }}
    </Loaded>
  );
}

export default function MessagesPage() {
  return <PlatformPage title="Messages">{(c) => <Messages c={c} />}</PlatformPage>;
}
