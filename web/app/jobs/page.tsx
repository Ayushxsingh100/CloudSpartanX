"use client";

import Link from "next/link";
import { useState } from "react";

import {
  Badge,
  Choice,
  Loaded,
  PlatformPage,
  useAction,
  useLoad,
  type PlatformContext,
} from "@/components/Platform";
import { call, callAll } from "@/lib/api";
import {
  canUpload,
  isOpen,
  outcomeLabel,
  plain,
  readFinding,
  readFix,
  ruleTitle,
  shortKey,
} from "@/lib/platform";
import { formatDate } from "@/lib/run";
import { anything } from "@/lib/shape";
import { readJob } from "@/lib/web";

const AGAIN: [string, string] = ["Files before the change", "Files after the change"];

/** The code before and after a change, chosen as files. */
function Files({ send, busy, word, labels }: {
  send: (body: unknown) => void;
  busy: boolean;
  word: string;
  labels: [string, string];
}) {
  async function read(input: HTMLInputElement): Promise<Record<string, string>> {
    const files = [...(input.files ?? [])];
    return Object.fromEntries(await Promise.all(files.map(async (f) => [f.name, await f.text()])));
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
      <label className="choice">
        {labels[0]}
        <input type="file" name="old" accept=".tf" multiple required />
      </label>
      <label className="choice">
        {labels[1]}
        <input type="file" name="new" accept=".tf" multiple required />
      </label>
      <button type="submit" className="btn" disabled={busy}>
        {word}
      </button>
    </form>
  );
}

/** The files of a failed check were deleted, so a new try sends them again. */
function Again({ send, busy }: { send: (body: unknown) => void; busy: boolean }) {
  const [open, setOpen] = useState(false);
  if (!open) {
    return (
      <button type="button" className="btn" onClick={() => setOpen(true)}>
        Try again
      </button>
    );
  }
  return (
    <>
      <p className="muted">The code was deleted after the job. Choose the files again.</p>
      <Files send={send} busy={busy} word="Send and try again" labels={AGAIN} />
    </>
  );
}

/** Register a change that passed its check, so that a person can decide about it. */
function Register({ c, job, hashes }: {
  c: PlatformContext;
  job: string;
  hashes: { before_hash: string; after_hash: string };
}) {
  const [open, setOpen] = useState(false);
  const [finding, setFinding] = useState("");
  const [resource, setResource] = useState("");
  const [kind, setKind] = useState("");
  const [link, setLink] = useState("");
  const [made, setMade] = useState("");
  const action = useAction(() => setOpen(false));
  const url = `${c.base}/findings`;
  const { value } = useLoad(url, (signal) => callAll(url, readFinding, signal));
  if (made) {
    return <Link href={c.to("/fix", { id: made })}>Open the fix</Link>;
  }
  if (!open) {
    return (
      <button type="button" className="btn" onClick={() => setOpen(true)}>
        Register this fix
      </button>
    );
  }
  return (
    <form
      className="filters"
      onSubmit={(e) => {
        e.preventDefault();
        const body = {
          job_id: job,
          before_hash: hashes.before_hash,
          after_hash: hashes.after_hash,
          resource: resource.trim(),
          change_kind: kind.trim(),
          pr_url: link.trim(),
          finding_id: finding || null,
        };
        void action.run(async () => {
          const fix = await call(`${c.base}/fixes`, readFix, { method: "POST", body });
          setMade(fix.id);
        });
      }}
    >
      <Loaded value={value}>
        {({ items }) => (
          <Choice
            label="Finding"
            value={finding}
            options={[
              ["", "No finding"],
              ...items
                .filter(isOpen)
                .map(
                  (f) => [f.id, `${ruleTitle(f.rule)}: ${shortKey(f.resource_key)}`] as const
                ),
            ]}
            onChange={setFinding}
          />
        )}
      </Loaded>
      <label className="choice">
        Resource
        <input
          required
          maxLength={300}
          placeholder="aws_security_group.web"
          value={resource}
          onChange={(e) => setResource(e.target.value)}
        />
      </label>
      <label className="choice">
        Short name of the change
        <input
          required
          maxLength={64}
          pattern="[a-z0-9_]+"
          title="Small letters, numbers and _ only"
          placeholder="close_ssh"
          value={kind}
          onChange={(e) => setKind(e.target.value)}
        />
      </label>
      <label className="choice">
        Pull request link
        <input
          type="url"
          maxLength={300}
          placeholder="https://github.com/name/repo/pull/1"
          value={link}
          onChange={(e) => setLink(e.target.value)}
        />
      </label>
      <button type="submit" className="btn" disabled={action.busy}>
        Register
      </button>
      {action.problem}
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
      {may && c.uploads ? (
        <section className="card no-print" aria-label="Check a change">
          <h2>Check a change</h2>
          <p className="muted">
            The server checks the Terraform files and deletes them after the job. Nothing in your
            cloud changes.
          </p>
          <Files
            busy={action.busy}
            word="Send for a check"
            labels={["Old Terraform files", "New Terraform files"]}
            send={(body) =>
              void action.run(() => call(`${c.base}/checks`, anything, { method: "POST", body }))
            }
          />
        </section>
      ) : null}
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
                      {j.checked ? (
                        <div>
                          Check: <Badge {...outcomeLabel(j.checked.status)} />
                        </div>
                      ) : null}
                    </span>
                    {may && c.uploads && j.checked?.status === "pass" ? (
                      <Register c={c} job={j.id} hashes={j.checked} />
                    ) : null}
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
