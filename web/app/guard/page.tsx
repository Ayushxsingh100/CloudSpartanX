"use client";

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
import { call, callItems } from "@/lib/api";
import {
  CLOUDS,
  type Cloud,
  guardLabel,
  plain,
  readGuardRule,
  readGuardRuleDetail,
  readNotes,
  readReading,
  SEVERITIES,
  severityTone,
  type GuardRule,
} from "@/lib/platform";
import { formatDate } from "@/lib/run";
import { nothing } from "@/lib/shape";

const EXPECTED: Record<string, string> = {
  breach: "rule is broken",
  clean: "rule is kept",
  not_checked: "Not checked",
};

function Cases({ examples }: { examples: { case: string; expected: string; actual: string }[] }) {
  if (examples.length === 0) return <p>This rule can not be proven any more. Write it again.</p>;
  return (
    <ul>
      {examples.map((e) => (
        <li key={e.case}>
          {plain(e.case)}: {EXPECTED[e.actual] ?? "Not checked"}
          {e.actual === e.expected ? "" : " (this is not what was expected)"}
        </li>
      ))}
    </ul>
  );
}

function Rule({ c, rule, notes, changed }: {
  c: PlatformContext;
  rule: GuardRule;
  notes: string[];
  changed: () => void;
}) {
  const url = `${c.base}/guard/rules/${rule.id}`;
  const [shown, setShown] = useState(false);
  const action = useAction(changed);
  const on = rule.state === "on";
  const last = rule.last_result;
  return (
    <article className="card">
      <div className="row-between">
        <h2 className="break">{rule.words}</h2>
        <span>
          <Badge word={rule.severity} tone={severityTone(rule.severity)} />{" "}
          <Badge {...guardLabel(rule)} />
        </span>
      </div>
      <p>
        <strong>What is really checked:</strong> {rule.plain}
      </p>
      <p>Counts for: {rule.clouds.map((c) => CLOUDS[c as Cloud] ?? c).join(", ")}.</p>
      {on && last ? (
        <p className="muted">
          Last scan{last.captured_at ? ` (${formatDate(last.captured_at)})` : ""}: {last.breaches}{" "}
          broken, {last.not_checked} not checked.
        </p>
      ) : null}
      {notes.map((n) => (
        <p key={n} className="muted">
          {n}
        </p>
      ))}
      {shown ? <RuleCases url={url} /> : null}
      <div className="button-row no-print">
        <button type="button" className="btn" onClick={() => setShown(!shown)}>
          {shown ? "Hide test cases" : "Show test cases"}
        </button>
        <button
          type="button"
          className="btn"
          disabled={!c.writes || action.busy}
          onClick={() =>
            void action.run(() =>
              on
                ? call(`${url}/off`, readGuardRule, { method: "POST" })
                : call(`${url}/on`, readGuardRule, {
                    method: "POST",
                    body: { policy_hash: rule.policy_hash },
                  })
            )
          }
        >
          {on ? "Switch off" : "Switch on"}
        </button>
        {on ? null : (
          <button
            type="button"
            className="btn"
            disabled={!c.triage || action.busy}
            onClick={() => void action.run(() => call(url, nothing, { method: "DELETE" }))}
          >
            Delete
          </button>
        )}
      </div>
      {action.problem}
    </article>
  );
}

function RuleCases({ url }: { url: string }) {
  const { value } = useLoad(url, (signal) => call(url, readGuardRuleDetail, { signal }));
  return (
    <>
      <h3>Test cases</h3>
      <Loaded value={value}>{(r) => <Cases examples={r.examples} />}</Loaded>
    </>
  );
}

function NewRule({ c, changed }: { c: PlatformContext; changed: () => void }) {
  const [words, setWords] = useState("");
  const [severity, setSeverity] = useState("High");
  const [reading, setReading] = useState<ReturnType<typeof readReading> | null>(null);
  const read = useAction(() => undefined);
  const save = useAction(() => {
    setWords("");
    setReading(null);
    changed();
  });
  return (
    <section className="card no-print">
      <h2>New rule</h2>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          setReading(null);
          void read.run(async () =>
            setReading(
              await call(`${c.base}/guard/read`, readReading, { method: "POST", body: { words } })
            )
          );
        }}
      >
        <label className="field-label" htmlFor="words">
          Write it in plain English
        </label>
        <input
          id="words"
          className="wide-input"
          required
          maxLength={300}
          placeholder="No GPU server may run longer than 6 hours"
          value={words}
          onChange={(e) => {
            setWords(e.target.value);
            setReading(null);
          }}
        />
        <div className="button-row">
          <button type="submit" className="btn" disabled={!c.triage || read.busy}>
            Show what it checks
          </button>
        </div>
      </form>
      {read.problem}
      {reading && reading.rule === null ? (
        <p className="notice notice-warn">
          {reading.status === "question" ? "This is not clear yet. " : "This is not possible. "}
          {reading.message}
        </p>
      ) : null}
      {reading?.rule ? (
        <div className="subcard">
          <p>
            <strong>What is really checked:</strong> {reading.rule.plain}
          </p>
          <Cases examples={reading.rule.examples} />
          <p>
            {reading.now === null
              ? "In your saved scans: not known, there is no scan."
              : reading.now.status === "not_checked" && reading.now.breaches === 0
                ? "In your newest scan: not checked. The scan did not read all that the rule needs."
                : `In your newest scan it would find ${reading.now.breaches} and could not check ${reading.now.not_checked}.`}
          </p>
          <div className="filters">
            <Choice label="Severity" value={severity} options={SEVERITIES} onChange={setSeverity} />
            <button
              type="button"
              className="btn btn-primary"
              disabled={save.busy}
              onClick={() =>
                void save.run(() =>
                  call(`${c.base}/guard/rules`, readGuardRule, {
                    method: "POST",
                    body: { words, severity },
                  })
                )
              }
            >
              Save this rule
            </button>
          </div>
          <p className="muted">A saved rule does nothing until you switch it on.</p>
        </div>
      ) : null}
      {save.problem}
    </section>
  );
}

function noteText(
  id: string,
  note: { kind: string; rules: string[]; shared: number },
  rules: GuardRule[]
): string | null {
  const other = rules.find((r) => note.rules.includes(r.id) && r.id !== id)?.words;
  if (!note.rules.includes(id) || other === undefined) return null;
  if (note.kind === "same_now") return `Finds the same as "${other}" in the last scan.`;
  return `Finds ${note.shared} of the same resources as "${other}" in the last scan.`;
}

function Guard({ c }: { c: PlatformContext }) {
  const { value, again } = useLoad(c.base, async (signal) => {
    const [rules, notes] = await Promise.all([
      callItems(`${c.base}/guard/rules`, readGuardRule, signal),
      call(`${c.base}/guard/conflicts`, readNotes, { signal }),
    ]);
    return { rules, notes: notes.notes };
  });
  return (
    <>
      <NewRule c={c} changed={again} />
      <Loaded value={value}>
        {({ rules, notes }) =>
          rules.length === 0 ? (
            <p className="notice">There is no rule yet.</p>
          ) : (
            <>
              {rules.map((r) => (
                <Rule
                  key={r.id}
                  c={c}
                  rule={r}
                  notes={notes.map((n) => noteText(r.id, n, rules)).filter((n) => n !== null)}
                  changed={again}
                />
              ))}
              <p className="muted">
                A rule runs on every scan that you upload while it is switched on.
              </p>
            </>
          )
        }
      </Loaded>
    </>
  );
}

export default function GuardPage() {
  return <PlatformPage title="Guard rules">{(c) => <Guard c={c} />}</PlatformPage>;
}
