import { ExampleBanner } from "@/components/ExampleBanner";
import { EXAMPLE_APPROVALS, EXAMPLE_FINDINGS, EXAMPLE_GUARD_RULES, EXAMPLE_RESOURCES } from "@/lib/platformData";

export default function DashboardPage() {
  const highCount = EXAMPLE_FINDINGS.filter((f) => f.severity === "High").length;
  const medCount = EXAMPLE_FINDINGS.filter((f) => f.severity === "Medium").length;
  const partialCount = EXAMPLE_RESOURCES.filter((r) => r.coverage !== "fresh").length;
  const waiting = EXAMPLE_APPROVALS.filter((a) => a.state === "waiting").length;
  const notCheckedRules = EXAMPLE_GUARD_RULES.filter((r) => r.status === "not_checked").length;

  return (
    <section>
      <h1>Dashboard</h1>
      <ExampleBanner />
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))", gap: "1rem" }}>
        <div className="card">
          <h2>Open High</h2>
          <p>{highCount}</p>
        </div>
        <div className="card">
          <h2>Open Medium</h2>
          <p>{medCount}</p>
        </div>
        <div className="card">
          <h2>Partial / Unknown</h2>
          <p>{partialCount} resource(s) — Not checked</p>
        </div>
        <div className="card">
          <h2>Guard Rules</h2>
          <p>{notCheckedRules} not checked</p>
        </div>
        <div className="card">
          <h2>Waiting Approvals</h2>
          <p>{waiting}</p>
        </div>
      </div>
    </section>
  );
}
