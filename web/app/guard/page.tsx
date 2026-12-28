import { ExampleBanner } from "@/components/ExampleBanner";
import { EXAMPLE_GUARD_RULES } from "@/lib/platformData";

export default function GuardPage() {
  return (
    <section>
      <h1>Guard Rules</h1>
      <ExampleBanner />
      {EXAMPLE_GUARD_RULES.map((r) => (
        <article key={r.id} className="card" style={{ marginTop: "1rem" }}>
          <h2>
            {r.name} — {r.state} ({r.status})
          </h2>
          <p>
            <strong>Your words:</strong> {r.plainWords}
          </p>
          <p>
            <strong>What is really checked:</strong> {r.realCheck}
          </p>
          <ul>
            {r.cases.map((c) => (
              <li key={c}>{c}</li>
            ))}
          </ul>
        </article>
      ))}
    </section>
  );
}
