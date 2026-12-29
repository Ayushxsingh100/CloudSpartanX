"use client";

import {
  Choice,
  ExportButtons,
  Loaded,
  PlatformPage,
  useLoad,
  type PlatformContext,
} from "@/components/Platform";
import { callAll, callItems } from "@/lib/api";
import { plain, readAudit, readMember } from "@/lib/platform";
import { formatDate } from "@/lib/run";

function History({ c }: { c: PlatformContext }) {
  const { value } = useLoad(c.base, async (signal) => {
    const [log, members] = await Promise.all([
      callAll(`${c.base}/audit`, readAudit, signal),
      callItems(`${c.base}/members`, readMember, signal),
    ]);
    return { log, members };
  });
  const [kind, actor] = [c.param("kind"), c.param("actor")];
  return (
    <Loaded value={value}>
      {({ log, members }) => {
        const who = (id: string | null) =>
          id === null
            ? "The program"
            : (members.find((m) => m.user_id === id)?.display_name ?? "A person who has left");
        const kinds = [...new Set(log.items.map((e) => e.action.split(".")[0]))].sort();
        const shown = log.items.filter(
          (e) =>
            (!kind || e.action.startsWith(`${kind}.`)) && (!actor || e.actor_id === actor)
        );
        return (
          <>
            <div className="filters no-print">
              <Choice
                label="About"
                value={kind}
                options={[["", "Everything"], ...kinds.map((k) => [k, plain(k)] as const)]}
                onChange={(v) => c.setParams({ kind: v })}
              />
              <Choice
                label="Who"
                value={actor}
                options={[["", "Everyone"], ...members.map((m) => [m.user_id, m.display_name] as const)]}
                onChange={(v) => c.setParams({ actor: v })}
              />
            </div>
            <section className="card">
              <p>
                {shown.length} of {log.more ? "at least " : ""}
                {log.items.length} events.
                {log.more ? " Only the newest 1000 are read here." : ""}
              </p>
              <ExportButtons
                name="history"
                rows={[
                  ["Number", "Time", "Who", "What", "ID"],
                  ...shown.map((e) => [
                    e.seq,
                    e.created_at,
                    who(e.actor_id),
                    e.action,
                    e.target_id ?? "",
                  ]),
                ]}
              />
              <div className="table-wrap">
                <table className="run-table">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>What</th>
                      <th>Who</th>
                    </tr>
                  </thead>
                  <tbody>
                    {shown.map((e) => (
                      <tr key={e.id}>
                        <td>{formatDate(e.created_at)}</td>
                        <td>
                          {plain(e.action)}
                          <div className="muted mono break">{e.target_id}</div>
                        </td>
                        <td>{who(e.actor_id)}</td>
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

export default function HistoryPage() {
  return <PlatformPage title="History">{(c) => <History c={c} />}</PlatformPage>;
}
