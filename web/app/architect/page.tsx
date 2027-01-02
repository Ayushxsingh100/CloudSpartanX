"use client";

import { useState } from "react";

import { Choice, PlatformPage, useAction, type PlatformContext } from "@/components/Platform";
import { call, isExample } from "@/lib/api";
import { readArchitect } from "@/lib/web";

const KINDS = ["static", "web", "container", "serverless", "job", "gpu", "internal", "queue",
  "analytics", "k8s", "backup"]; // prettier-ignore

function Architect({ c }: { c: PlatformContext }) {
  const [kind, setKind] = useState("");
  const [db, setDb] = useState("");
  const [budget, setBudget] = useState("");
  const [answer, setAnswer] = useState<ReturnType<typeof readArchitect> | null>(null);
  const action = useAction(() => undefined);
  return (
    <>
      <form
        className="card"
        onSubmit={(e) => {
          e.preventDefault();
          setAnswer(null);
          const body = {
            kind: kind || null,
            needs_db: db === "" ? null : db === "yes",
            budget_usd: budget || null,
          };
          void action.run(async () =>
            setAnswer(
              await call(`${c.base}/architect`, readArchitect, { method: "POST", body })
            )
          );
        }}
      >
        <h2>A new system</h2>
        {answer === null ? (
          <p>No data yet: answer the three questions.</p>
        ) : null}
        {isExample ? <p className="muted">The example cannot answer. Use a real project.</p> : null}
        <div className="filters">
          <Choice
            label="What kind of app is it?"
            value={kind}
            options={[["", "Not said"], ...KINDS.map((k) => [k, k] as const)]}
            onChange={setKind}
          />
          <Choice
            label="Does it need a database?"
            value={db}
            options={[["", "Not said"], ["yes", "Yes"], ["no", "No"]]}
            onChange={setDb}
          />
          <label className="choice">
            Monthly budget in USD
            <input inputMode="decimal" value={budget} onChange={(e) => setBudget(e.target.value)} />
          </label>
          <button type="submit" className="btn btn-primary" disabled={isExample || action.busy}>
            Recommend
          </button>
        </div>
      </form>
      {action.problem}
      {answer ? (
        <section className="card" aria-label="Recommendation">
          {answer.questions ? (
            <ul>
              {answer.questions.map((q) => (
                <li key={q}>{q}</li>
              ))}
            </ul>
          ) : null}
          {answer.message ? <p>{answer.message}</p> : null}
          {answer.title ? (
            <>
              <h2>{answer.title}</h2>
              <p>
                Parts: {answer.parts?.join(", ")}. Estimate: {answer.estimate_usd_month}.
              </p>
              {answer.budget_note ? <p className="notice notice-warn">{answer.budget_note}</p> : null}
              <p className="muted">{answer.why_not_others}</p>
            </>
          ) : null}
          {answer.terraform ? (
            <>
              <h3>Terraform to copy</h3>
              <pre className="code-block" tabIndex={0}>
                {answer.terraform}
              </pre>
              <button
                type="button"
                className="btn"
                onClick={() => void navigator.clipboard.writeText(answer.terraform ?? "")}
              >
                Copy Terraform
              </button>
            </>
          ) : null}
        </section>
      ) : null}
    </>
  );
}

export default function ArchitectPage() {
  return <PlatformPage title="Architect">{(c) => <Architect c={c} />}</PlatformPage>;
}
