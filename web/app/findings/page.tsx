"use client";

import { ExampleBanner } from "@/components/ExampleBanner";
import { buildCsv, EXAMPLE_FINDINGS } from "@/lib/platformData";

export default function FindingsPage() {
  function exportCsv() {
    const csv = buildCsv(
      ["id", "rule", "severity", "state", "score", "resource"],
      EXAMPLE_FINDINGS.map((f) => [
        f.id,
        f.rule,
        f.severity,
        f.state,
        f.atLeast ? `at least ${f.score}` : f.score,
        f.resourceKey,
      ])
    );
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "cloudspartanx-findings.csv";
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <section>
      <h1>Findings</h1>
      <ExampleBanner />
      <button type="button" onClick={exportCsv}>
        Export CSV
      </button>
      {EXAMPLE_FINDINGS.map((f) => (
        <article key={f.id} className="card" style={{ marginTop: "1rem" }}>
          <h2>
            [{f.severity}] {f.rule} ({f.state})
          </h2>
          <p>
            Risk score: <strong>{f.atLeast ? `at least ${f.score}` : f.score}</strong>
          </p>
          <p>Lines: {f.scoreLines.join(" · ")}</p>
          <p>Resource: {f.resourceKey}</p>
          <p>History: {f.history.join(", ")}</p>
        </article>
      ))}
    </section>
  );
}
