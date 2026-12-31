"use client";

import { useState } from "react";

import { Loaded, useAction, useLoad, type PlatformContext } from "@/components/Platform";
import { call, isExample } from "@/lib/api";
import { formatDate } from "@/lib/run";
import { readNoteList } from "@/lib/web";

/** Notes shared in the project. Only the writer changes a note, and every version stays. */
export function Notes({ c, kind, subject }: { c: PlatformContext; kind: string; subject: string }) {
  const url = `${c.base}/notes?kind=${kind}&subject=${encodeURIComponent(subject)}`;
  const { value, again } = useLoad(url, (signal) => call(url, readNoteList, { signal }));
  const [draft, setDraft] = useState("");
  const [editing, setEditing] = useState<{ id: string; text: string } | null>(null);
  const action = useAction(() => {
    setDraft("");
    setEditing(null);
    again();
  });
  const send = (path: string, method: string, body?: unknown) =>
    void action.run(() => call(`${c.base}/notes${path}`, readNoteList, { method, body }));
  return (
    <section className="card">
      <h2>Notes</h2>
      <Loaded value={value}>
        {({ items }) =>
          items.length === 0 ? (
            <p>No data yet: nobody has written a note.</p>
          ) : (
            <ul className="plain-list">
              {items.map((n) => (
                <li key={n.id}>
                  <strong>{n.author}</strong>{" "}
                  <span className="muted">{formatDate(n.created_at)}</span>
                  <p className="break">{n.removed ? <em>Removed by its writer.</em> : n.text}</p>
                  {n.history.length > 1 ? (
                    <details>
                      <summary>Earlier versions</summary>
                      <ul>
                        {n.history.slice(0, -1).map((h) => (
                          <li key={h.at} className="break">
                            {formatDate(h.at)}: {h.text}
                          </li>
                        ))}
                      </ul>
                    </details>
                  ) : null}
                  {n.mine && !n.removed && !isExample ? (
                    <div className="button-row no-print">
                      <button
                        type="button"
                        className="btn"
                        onClick={() => setEditing({ id: n.id, text: n.text })}
                      >
                        Change
                      </button>
                      <button type="button" className="btn" onClick={() => send(`/${n.id}`, "DELETE")}>
                        Remove
                      </button>
                    </div>
                  ) : null}
                </li>
              ))}
            </ul>
          )
        }
      </Loaded>
      {isExample ? null : (
        <form
          className="no-print"
          onSubmit={(e) => {
            e.preventDefault();
            if (editing) send(`/${editing.id}`, "PATCH", { text: editing.text });
            else send("", "POST", { kind, subject, text: draft });
          }}
        >
          <label className="field-label" htmlFor="note">
            {editing ? "Change your note" : "New note"}
          </label>
          <input
            id="note"
            className="wide-input"
            required
            maxLength={2000}
            value={editing ? editing.text : draft}
            onChange={(e) =>
              editing ? setEditing({ ...editing, text: e.target.value }) : setDraft(e.target.value)
            }
          />
          <div className="button-row">
            <button type="submit" className="btn" disabled={action.busy}>
              Save note
            </button>
          </div>
        </form>
      )}
      {action.problem}
    </section>
  );
}
