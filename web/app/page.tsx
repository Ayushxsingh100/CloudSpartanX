"use client";

import { useState } from "react";

import { RunDetails } from "@/components/RunDetails";
import { Tour } from "@/components/Tour";
import { TrickChecker } from "@/components/TrickChecker";
import demoRunData from "@/data/demo-run.json";
import { validateRunDocument } from "@/lib/run";

const parsedDemo = validateRunDocument(demoRunData);

export default function DemoPage() {
  const [opened, setOpened] = useState(false);
  const [step, setStep] = useState(1);

  return (
    <div className="stack">
      {parsedDemo.ok ? <Tour run={parsedDemo.run} /> : null}

      <section className="card">
        <h1>CloudSpartanX</h1>
        <p>
          An AI can suggest a Terraform fix. Only the deterministic checker decides if the fix is
          safe.
        </p>
        <p className="muted">
          This demo runs without an account. It uses a recorded run with a simulated AWS account
          and a scripted model, not a real AI.
        </p>
        {!opened ? (
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => setOpened(true)}
          >
            Try the demo
          </button>
        ) : null}
      </section>

      {opened ? (
        <>
          <section className="card">
            <div className="row-between">
              <h2>Watch a fix</h2>
              <div className="button-row" style={{ margin: 0 }}>
                <button
                  type="button"
                  className="btn btn-secondary"
                  disabled={step <= 1}
                  onClick={() => setStep((s) => Math.max(1, s - 1))}
                >
                  Previous step
                </button>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={step >= 5}
                  onClick={() => setStep((s) => Math.min(5, s + 1))}
                >
                  Next step
                </button>
                <button
                  type="button"
                  className="btn btn-ghost"
                  onClick={() => setStep(5)}
                >
                  Show all steps
                </button>
              </div>
            </div>
            <p className="muted">
              Step {step} of 5. Recorded run using simulated AWS and a scripted model, not a real AI.
            </p>
          </section>

          {parsedDemo.ok ? (
            <RunDetails run={parsedDemo.run} showStepNumbers stepLimit={step} />
          ) : (
            <section className="card">
              <p className="notice notice-block">
                Demo run data is invalid: {parsedDemo.error}
              </p>
            </section>
          )}

          <TrickChecker />
        </>
      ) : null}
    </div>
  );
}
