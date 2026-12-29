"use client";

import { useState } from "react";

import { ExampleBanner } from "@/components/ExampleBanner";
import { EXAMPLE_APPROVALS } from "@/lib/platformData";

export default function ApprovalsPage() {
  const [role] = useState<"viewer" | "approver" | "owner">("viewer");
  const canDecide = role === "owner" || role === "approver";

  return (
    <section>
      <h1>Fixes &amp; Approvals</h1>
      <ExampleBanner />
      <p>
        Current role: <strong>{role}</strong> (server always enforces authorization).
      </p>
      {EXAMPLE_APPROVALS.map((a) => (
        <article key={a.id} className="card" style={{ marginTop: "1rem" }}>
          <h2>
            {a.resource} ({a.version}) — {a.state}
          </h2>
          <p>Check verdict: <strong>{a.checkOutcome}</strong></p>
          <p>Not checked: {a.notChecked.join(", ")}</p>
          <p>Cost estimate: {a.cost}</p>
          <p>Impact: {a.impact}</p>
          <button type="button" disabled={!canDecide || a.checkOutcome !== "PASS"}>
            Approve
          </button>{" "}
          <button type="button" disabled={!canDecide}>
            Reject
          </button>
        </article>
      ))}
    </section>
  );
}
