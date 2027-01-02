"use client";

import { useEffect, useState, type ReactNode } from "react";

import { statusLabel, type RunDocument } from "@/lib/run";
import { keepTourClosed, tourWasClosed } from "@/lib/tour";

const SHOWN_RULES = 4;
const SHOWN_LINES = 10;

/** Seven short steps through the recorded example: from the problem to the proof. */
function steps(run: RunDocument): { title: string; body: ReactNode }[] {
  const refused = run.tries.find((t) => t.result !== "PASS");
  const changed = run.diff
    .split("\n")
    .filter((line) => /^[+-](?![+-])/.test(line))
    .slice(0, SHOWN_LINES);
  const more = run.check.rules.length - SHOWN_RULES;
  return [
    {
      title: "The problem",
      body: (
        <p>
          {run.finding.severity}: {run.finding.description}
        </p>
      ),
    },
    {
      title: "Where it is in the code",
      body: (
        <p>
          {run.finding.file}, line {run.finding.line}: {run.finding.address}
        </p>
      ),
    },
    {
      title: "A fix that the checker refused",
      body: <p>{refused ? `${refused.result}: ${refused.reason}` : "No try was refused."}</p>,
    },
    { title: "The change that passed", body: <pre>{changed.join("\n")}</pre> },
    {
      title: "What the checker looked at",
      body: (
        <>
          <ul>
            {run.check.rules.slice(0, SHOWN_RULES).map((rule) => (
              <li key={`${rule.rule} ${rule.pair}`}>
                {rule.rule}: {rule.outcome}
              </li>
            ))}
          </ul>
          <p>
            {more > 0 ? `And ${more} more. ` : ""}
            Not checked: {run.check.not_checked.length}.
          </p>
        </>
      ),
    },
    {
      title: "A person decides",
      body: (
        <p>
          The change goes into a pull request. A person reads it and decides. The program never
          changes the cloud.
        </p>
      ),
    },
    {
      title: "The proof",
      body: (
        <>
          <p>
            After the merge a second scan looked again. Result:{" "}
            <strong>{statusLabel(run.status).label}</strong>
          </p>
          <ul>
            {(run.second_scan?.reasons ?? ["No second scan yet."]).map((reason) => (
              <li key={reason}>{reason}</li>
            ))}
          </ul>
        </>
      ),
    },
  ];
}

export function Tour({ run }: { run: RunDocument }) {
  // null: not read yet, so nothing flashes on the page of someone who closed it.
  const [open, setOpen] = useState<boolean | null>(null);
  const [at, setAt] = useState(0);

  useEffect(() => {
    void tourWasClosed().then((closed) => setOpen(!closed));
  }, []);

  if (open === null) return null;
  if (!open) {
    return (
      <div>
        <button
          type="button"
          className="btn btn-ghost"
          onClick={() => {
            setAt(0);
            setOpen(true);
          }}
        >
          Show the tour
        </button>
      </div>
    );
  }
  const all = steps(run);
  const close = async () => {
    await keepTourClosed();
    setOpen(false);
  };
  return (
    <section className="card tour" aria-label="Tour">
      <p className="muted">
        Step {at + 1} of {all.length}. A recorded example: simulated AWS, no real AI.
      </p>
      <div aria-live="polite">
        <h2>{all[at].title}</h2>
        {all[at].body}
      </div>
      <div className="button-row">
        <button
          type="button"
          className="btn btn-secondary"
          aria-disabled={at === 0}
          onClick={() => setAt(Math.max(0, at - 1))}
        >
          Back in the tour
        </button>
        <button
          type="button"
          className="btn btn-primary"
          aria-disabled={at === all.length - 1}
          onClick={() => setAt(Math.min(all.length - 1, at + 1))}
        >
          Next in the tour
        </button>
        <button type="button" className="btn btn-ghost" onClick={() => void close()}>
          Close the tour
        </button>
      </div>
    </section>
  );
}
