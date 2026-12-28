"use client";

import {
  formatDate,
  outcomeTone,
  outcomeWord,
  statusLabel,
  type RunDocument,
} from "@/lib/run";

interface RunDetailsProps {
  run: RunDocument;
  showStepNumbers?: boolean;
  stepLimit?: number;
}

export function RunDetails({ run, showStepNumbers = false, stepLimit }: RunDetailsProps) {
  const status = statusLabel(run.status);
  const show = (step: number) => (stepLimit === undefined ? true : step <= stepLimit);
  const stepPrefix = (step: number) => (showStepNumbers ? `${step}. ` : "");

  return (
    <div className="stack">
      <section className="card">
        <div className="row-between">
          <div>
            <h2>Run summary</h2>
            <p className="muted">
              {formatDate(run.created_at)} · Model: <strong>{run.model || "Unknown"}</strong>
            </p>
          </div>
          {show(5) ? (
            <span className={`badge badge-${status.tone}`}>{status.label}</span>
          ) : null}
        </div>
        {run.model_notice ? <p className="notice">{run.model_notice}</p> : null}
        {run.simulated_aws ? (
          <p className="notice">
            This run used a simulated AWS account, not a real AWS account.
          </p>
        ) : null}
      </section>

      {show(1) ? (
        <section className="card">
          <h3>{stepPrefix(1)}Problem found</h3>
          <p>{run.finding.description || "Unknown problem"}</p>
          <dl className="meta-grid">
            <div>
              <dt>Type</dt>
              <dd>{run.finding.type || "Unknown"}</dd>
            </div>
            <div>
              <dt>Severity</dt>
              <dd>{run.finding.severity || "Unknown"}</dd>
            </div>
            <div>
              <dt>Resource</dt>
              <dd className="mono">{run.finding.address || "Unknown"}</dd>
            </div>
            <div>
              <dt>Security group</dt>
              <dd className="mono">{run.finding.group || "Unknown"}</dd>
            </div>
            <div>
              <dt>File and line</dt>
              <dd className="mono">
                {run.finding.file ? `${run.finding.file}:${run.finding.line || 0}` : "Unknown"}
              </dd>
            </div>
          </dl>
        </section>
      ) : null}

      {show(2) ? (
        <section className="card">
          <h3>{stepPrefix(2)}AI fix attempts</h3>
          {run.tries.length === 0 ? (
            <p className="muted">No fix attempts were recorded.</p>
          ) : (
            <div className="stack-sm">
              {run.tries.map((attempt) => {
                const tone = outcomeTone(attempt.result);
                return (
                  <article key={attempt.number} className="subcard">
                    <div className="row-between">
                      <strong>Try {attempt.number}</strong>
                      <span className={`badge badge-${tone}`}>{outcomeWord(attempt.result)}</span>
                    </div>
                    <p>{attempt.reason || "No reason recorded."}</p>
                    {attempt.documents.length > 0 ? (
                      <p className="muted">
                        Notes used: <span className="mono">{attempt.documents.join(", ")}</span>
                      </p>
                    ) : null}
                  </article>
                );
              })}
            </div>
          )}
        </section>
      ) : null}

      {show(3) ? (
        <section className="card">
          <h3>{stepPrefix(3)}Code change</h3>
          {run.diff ? (
            <pre className="code-block" tabIndex={0}>
              {run.diff}
            </pre>
          ) : (
            <p className="muted">No code diff was recorded.</p>
          )}
        </section>
      ) : null}

      {show(4) ? (
        <section className="card">
          <h3>{stepPrefix(4)}What was proven</h3>
          <p>
            Overall check:{" "}
            <span className={`badge badge-${outcomeTone(run.check.outcome)}`}>
              {outcomeWord(run.check.outcome)}
            </span>
          </p>
          {run.check.rules.length === 0 ? (
            <p className="muted">No rule results were recorded.</p>
          ) : (
            <ul className="plain-list">
              {run.check.rules.map((rule, idx) => (
                <li key={`${rule.rule}-${idx}`} className="rule-row">
                  <span className={`badge badge-${outcomeTone(rule.outcome)}`}>
                    {outcomeWord(rule.outcome)}
                  </span>
                  <span className="mono">{rule.rule}</span>
                  <span>{rule.pair ? `(${rule.pair}) ` : ""}{rule.reason}</span>
                </li>
              ))}
            </ul>
          )}

          <h4>What was not checked</h4>
          {run.check.not_checked.length === 0 ? (
            <p className="muted">Nothing was left unjudged.</p>
          ) : (
            <ul>
              {run.check.not_checked.map((item, idx) => (
                <li key={idx}>{item}</li>
              ))}
            </ul>
          )}

          {run.check.existing_problems.length > 0 ? (
            <>
              <h4>Existing problems</h4>
              <ul>
                {run.check.existing_problems.map((item, idx) => (
                  <li key={idx}>{item}</li>
                ))}
              </ul>
            </>
          ) : null}
        </section>
      ) : null}

      {show(5) ? (
        <section className="card">
          <h3>{stepPrefix(5)}Second scan</h3>
          {run.second_scan === null ? (
            <p className="muted">Waiting for the second scan after deploy.</p>
          ) : (
            <>
              <p>
                Result:{" "}
                <span className={`badge badge-${run.second_scan.trusted ? "pass" : "warn"}`}>
                  {run.second_scan.trusted ? "Trusted" : "Not trusted"}
                </span>
              </p>
              {run.second_scan.reasons.length > 0 ? (
                <ul>
                  {run.second_scan.reasons.map((reason, idx) => (
                    <li key={idx}>{reason}</li>
                  ))}
                </ul>
              ) : null}
            </>
          )}
        </section>
      ) : null}
      {show(5) && run.ai_explanation ? (
        <section className="card">
          <h3>Written by AI, not part of the proof</h3>
          <dl className="meta-grid">
            <div>
              <dt>Problem</dt>
              <dd>{run.ai_explanation.problem}</dd>
            </div>
            <div>
              <dt>Change</dt>
              <dd>{run.ai_explanation.change}</dd>
            </div>
            <div>
              <dt>Proof</dt>
              <dd>{run.ai_explanation.proof}</dd>
            </div>
          </dl>
        </section>
      ) : null}
    </div>
  );
}
