"use client";

import { useState } from "react";

import { Loaded, PlatformPage, useAction, useLoad, type PlatformContext } from "@/components/Platform";
import { call, callAll } from "@/lib/api";
import { canUpload, plain } from "@/lib/platform";
import { formatDate } from "@/lib/run";
import { anything } from "@/lib/shape";
import { readJob } from "@/lib/web";

/** The files of a failed check were deleted, so a new try sends them again. */
function Again({ send, busy }: { send: (body: unknown) => void; busy: boolean }) {
  const [open, setOpen] = useState(false);
  async function read(input: HTMLInputElement): Promise<Record<string, string>> {
    const files = [...(input.files ?? [])];
    return Object.fromEntries(await Promise.all(files.map(async (f) => [f.name, await f.text()])));
  }
  if (!open) {
    return (
      <button type="button" className="btn" onClick={() => setOpen(true)}>
        Try again
      </button>
    );
  }
  return (
    <form
      className="filters"
      onSubmit={(e) => {
        e.preventDefault();
        const form = e.currentTarget;
        const pick = (n: string) => form.elements.namedItem(n) as HTMLInputElement;
        void Promise.all([read(pick("old")), read(pick("new"))]).then(([old_files, new_files]) =>
          send({ old_files, new_files })
        );
      }}
    >
      <p className="muted">The code was deleted after the job. Choose the files again.</p>
      <label className="choice">
        Files before the change
        <input type="file" name="old" accept=".tf" multiple required />
      </label>
      <label className="choice">
        Files after the change
        <input type="file" name="new" accept=".tf" multiple required />
      </label>
      <button type="submit" className="btn" disabled={busy}>
        Send and try again
      </button>
    </form>
  );
}

function Jobs({ c }: { c: PlatformContext }) {
  const { value, again } = useLoad(c.base, (s) => callAll(`${c.base}/jobs`, readJob, s));
  const action = useAction(again);
  const may = canUpload(c.project.role);
  const post = (id: string, step: string, body?: unknown) =>
    void action.run(() => call(`${c.base}/jobs/${id}/${step}`, anything, { method: "POST", body }));
  return (
    <>
      <div className="button-row no-print">
        <button type="button" className="btn" onClick={again}>
          Read again
        </button>
      </div>
      {action.problem}
      <Loaded value={value}>
        {({ items, more }) =>
          items.length === 0 ? (
            <p className="notice">No data yet: no job was started.</p>
          ) : (
            <section className="card">
              <p>
                {items.length} {more ? "newest " : ""}jobs.
              </p>
              <ul className="plain-list">
                {items.map((j) => (
                  <li key={j.id} className="row-between">
                    <span className="break">
                      <strong>{plain(j.kind)}</strong>: {plain(j.status)}, try {j.attempts} of{" "}
                      {j.max_attempts}, {formatDate(j.created_at)}
                      {j.error ? <div className="muted">{j.error}</div> : null}
                    </span>
                    {may && (j.status === "queued" || j.status === "running") ? (
                      <button type="button" className="btn" onClick={() => post(j.id, "cancel")}>
                        Cancel
                      </button>
                    ) : null}
                    {may && j.status === "failed" ? (
                      <Again busy={action.busy} send={(body) => post(j.id, "retry", body)} />
                    ) : null}
                  </li>
                ))}
              </ul>
            </section>
          )
        }
      </Loaded>
    </>
  );
}

export default function JobsPage() {
  return <PlatformPage title="Jobs">{(c) => <Jobs c={c} />}</PlatformPage>;
}
