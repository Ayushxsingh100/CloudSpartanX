"use client";

import { useEffect, useRef, useState } from "react";

import { outcomeTone, outcomeWord } from "@/lib/run";

interface CheckerRule {
  rule: string;
  outcome: string;
  reason: string;
}

interface CheckerReport {
  outcome: string;
  reasons?: string[];
  rules?: CheckerRule[];
  not_checked?: string[];
}

type WorkerState = "idle" | "loading" | "ready" | "error";

const SSH_RULE_BLOCK = `resource "aws_security_group_rule" "app_ssh_public" {
  type              = "ingress"
  protocol          = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.app.id
}`;

const EGRESS_RULE_BLOCK = `resource "aws_security_group_rule" "app_egress_all" {
  type              = "egress"
  protocol          = "-1"
  from_port         = 0
  to_port           = 0
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.app.id
}`;

function removeBlock(source: string, block: string): string {
  if (source.includes(block)) {
    return source.replace(block, "").replace(/\n{3,}/g, "\n\n");
  }
  const normalized = block.replaceAll("\n", "\r\n");
  if (source.includes(normalized)) {
    return source.replace(normalized, "").replace(/\n{3,}/g, "\n\n");
  }
  // Fallback: remove by resource header up to matching closing brace.
  const header = block.split("\n", 1)[0];
  const start = source.indexOf(header);
  if (start === -1) {
    return source;
  }
  const end = source.indexOf("\n}", start);
  if (end === -1) {
    return source;
  }
  return (source.slice(0, start) + source.slice(end + 2)).replace(/\n{3,}/g, "\n\n");
}

function hideInTwoHalves(source: string): string {
  const start = source.indexOf('resource "aws_security_group_rule" "app_ssh_public"');
  if (start === -1) {
    return source;
  }
  const end = source.indexOf("\n}", start);
  if (end === -1) {
    return source;
  }
  const rule = source.slice(start, end + 2);
  const replaced = rule.replace(
    '["0.0.0.0/0"]',
    '["0.0.0.0/1", "128.0.0.0/1"]'
  );
  return source.slice(0, start) + replaced + source.slice(end + 2);
}

export function TrickChecker() {
  const [opened, setOpened] = useState(false);

  return opened ? (
    <OpenTrickChecker />
  ) : (
    <section className="card">
      <h3>Try to trick the checker</h3>
      <p className="muted">
        Edit the demo code and get a real verdict. This downloads about 14 MB and runs on your own
        computer. Your code is not sent anywhere.
      </p>
      <button type="button" className="btn btn-primary" onClick={() => setOpened(true)}>
        Open the checker
      </button>
    </section>
  );
}

function OpenTrickChecker() {
  const [workerState, setWorkerState] = useState<WorkerState>("idle");
  const [workerError, setWorkerError] = useState("");
  const [originalCode, setOriginalCode] = useState("");
  const [editedCode, setEditedCode] = useState("");
  const [checking, setChecking] = useState(false);
  const [report, setReport] = useState<CheckerReport | null>(null);
  const [checkError, setCheckError] = useState("");

  const workerRef = useRef<Worker | null>(null);
  const timeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const nextIdRef = useRef(1);
  const pendingRef = useRef<Map<number, (data: { report?: CheckerReport; error?: string }) => void>>(
    new Map()
  );

  useEffect(() => {
    let cancelled = false;
    setWorkerState("loading");
    setWorkerError("");

    const timer = setTimeout(() => {
      if (cancelled) return;
      workerRef.current?.terminate();
      workerRef.current = null;
      setWorkerState("error");
      setWorkerError("The checker download took longer than 60 seconds. Reload the page to try again.");
    }, 60_000);
    timeoutRef.current = timer;

    fetch("/checker.json")
      .then((res) => {
        if (!res.ok) {
          throw new Error("Could not load demo code. Reload the page.");
        }
        return res.json();
      })
      .then((bundle: { demo?: string }) => {
        if (cancelled) return;
        const demo = typeof bundle.demo === "string" ? bundle.demo : "";
        setOriginalCode(demo);
        setEditedCode(demo);

        const worker = new Worker("/checker-worker.js");
        workerRef.current = worker;

        worker.onmessage = (event: MessageEvent) => {
          const data = event.data ?? {};
          if (data.ready) {
            if (timeoutRef.current) {
              clearTimeout(timeoutRef.current);
              timeoutRef.current = null;
            }
            if (!cancelled) {
              setWorkerState("ready");
            }
            return;
          }
          if (data.failed) {
            if (timeoutRef.current) {
              clearTimeout(timeoutRef.current);
              timeoutRef.current = null;
            }
            if (!cancelled) {
              setWorkerState("error");
              setWorkerError(`${String(data.failed)}. Reload the page to try again.`);
            }
            return;
          }
          if (typeof data.id === "number") {
            const resolver = pendingRef.current.get(data.id);
            if (resolver) {
              pendingRef.current.delete(data.id);
              resolver({ report: data.report, error: data.error });
            }
          }
        };

        worker.onerror = () => {
          if (timeoutRef.current) {
            clearTimeout(timeoutRef.current);
            timeoutRef.current = null;
          }
          if (!cancelled) {
            setWorkerState("error");
            setWorkerError("The browser checker stopped working. Reload the page.");
          }
          pendingRef.current.forEach((resolve) => resolve({ error: "the checker stopped" }));
          pendingRef.current.clear();
        };
      })
      .catch((err: unknown) => {
        if (timeoutRef.current) {
          clearTimeout(timeoutRef.current);
          timeoutRef.current = null;
        }
        if (!cancelled) {
          setWorkerState("error");
          setWorkerError(err instanceof Error ? err.message : "Could not load the checker. Reload the page.");
        }
      });

    return () => {
      cancelled = true;
      if (timeoutRef.current) {
        clearTimeout(timeoutRef.current);
        timeoutRef.current = null;
      }
      workerRef.current?.terminate();
      workerRef.current = null;
      pendingRef.current.clear();
    };
  }, []);

  // A verdict belongs to the code it was made for, so every change removes the old one.
  function changeCode(code: string) {
    setEditedCode(code);
    setReport(null);
    setCheckError("");
  }

  async function runCheck() {
    if (!workerRef.current || workerState !== "ready") {
      return;
    }
    setChecking(true);
    setCheckError("");
    setReport(null);

    const id = nextIdRef.current++;
    const result = await new Promise<{ report?: CheckerReport; error?: string }>((resolve) => {
      pendingRef.current.set(id, resolve);
      workerRef.current?.postMessage({ id, old: originalCode, new: editedCode });
    });

    setChecking(false);
    if (result.error) {
      setCheckError(`${result.error}. Change the code, or reload the page.`);
      return;
    }
    if (result.report) {
      setReport(result.report);
    }
  }

  return (
    <section className="card">
      <h3>Try to trick the checker</h3>
      <p className="muted">
        This runs the real CloudSpartanX checker on your own computer. Your code is not sent anywhere.
      </p>

      {workerState === "loading" ? (
        <p className="notice" role="status">
          Downloading the checker (about 14 MB) and starting Python in your browser...
        </p>
      ) : null}

      {workerState === "error" ? (
        <p className="notice notice-block" role="alert">
          Could not start the browser checker: {workerError}
        </p>
      ) : null}

      <div className="button-row">
        <button
          type="button"
          className="btn btn-secondary"
          disabled={!originalCode || checking}
          onClick={() => changeCode(removeBlock(originalCode, SSH_RULE_BLOCK))}
        >
          Close SSH
        </button>
        <button
          type="button"
          className="btn btn-secondary"
          disabled={!originalCode || checking}
          onClick={() => changeCode(removeBlock(removeBlock(originalCode, SSH_RULE_BLOCK), EGRESS_RULE_BLOCK))}
        >
          Close SSH and break the database
        </button>
        <button
          type="button"
          className="btn btn-secondary"
          disabled={!originalCode || checking}
          onClick={() => changeCode(hideInTwoHalves(originalCode))}
        >
          Hide it in two halves
        </button>
      </div>

      <label htmlFor="terraform-editor" className="field-label">
        Edited Terraform code
      </label>
      <textarea
        id="terraform-editor"
        className="editor"
        value={editedCode}
        readOnly={checking}
        onChange={(event) => changeCode(event.target.value)}
        spellCheck={false}
        rows={16}
      />

      <div className="button-row">
        <button
          type="button"
          className="btn btn-primary"
          disabled={workerState !== "ready" || checking || !originalCode}
          onClick={runCheck}
        >
          {checking ? "Checking..." : "Check"}
        </button>
        <button
          type="button"
          className="btn btn-ghost"
          disabled={!originalCode || checking}
          onClick={() => changeCode(originalCode)}
        >
          Reset
        </button>
      </div>

      {checkError ? (
        <p className="notice notice-block" role="alert">
          Check failed: {checkError}
        </p>
      ) : null}

      {report ? (
        <div className="subcard" role="region" aria-label="Check result">
          <div className="row-between">
            <strong>Checker result</strong>
            <span className={`badge badge-${outcomeTone(report.outcome)}`}>
              {outcomeWord(report.outcome)}
            </span>
          </div>
          {report.reasons && report.reasons.length > 0 ? (
            <ul>
              {report.reasons.map((reason, idx) => (
                <li key={idx}>{reason}</li>
              ))}
            </ul>
          ) : (
            <p className="muted">No problems reported.</p>
          )}
          {report.not_checked && report.not_checked.length > 0 ? (
            <>
              <h4>Not checked</h4>
              <ul>
                {report.not_checked.map((item, idx) => (
                  <li key={idx}>{item}</li>
                ))}
              </ul>
            </>
          ) : null}
        </div>
      ) : null}
    </section>
  );
}
