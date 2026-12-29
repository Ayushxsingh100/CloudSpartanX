"use client";

import { useState } from "react";

import { ExampleBanner } from "@/components/ExampleBanner";
import { EXAMPLE_RESOURCES } from "@/lib/platformData";

export default function ResourcesPage() {
  const [query, setQuery] = useState("");
  const items = EXAMPLE_RESOURCES.filter(
    (r) =>
      r.name.toLowerCase().includes(query.toLowerCase()) ||
      r.service.toLowerCase().includes(query.toLowerCase())
  );

  return (
    <section>
      <h1>Resources</h1>
      <ExampleBanner />
      <label>
        Search resources{" "}
        <input
          type="search"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="ec2, rds, lambda..."
        />
      </label>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Name</th>
              <th>Service</th>
              <th>Type</th>
              <th>Region</th>
              <th>Findings</th>
              <th>Coverage</th>
            </tr>
          </thead>
          <tbody>
            {items.map((r) => (
              <tr key={r.key}>
                <td>{r.name}</td>
                <td>{r.service}</td>
                <td>{r.type}</td>
                <td>{r.region}</td>
                <td>{r.findingsCount}</td>
                <td>{r.coverage === "fresh" ? "Fresh" : `${r.coverage} (Not checked)`}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
