"use client";

import { useState } from "react";

import { ExampleBanner } from "@/components/ExampleBanner";
import { EXAMPLE_AUDIT } from "@/lib/platformData";

export default function HistoryPage() {
  const [filter, setFilter] = useState("");
  const items = EXAMPLE_AUDIT.filter((e) =>
    e.action.toLowerCase().includes(filter.toLowerCase())
  );

  return (
    <section>
      <h1>History (Audit Log)</h1>
      <ExampleBanner />
      <label>
        Filter by action{" "}
        <input
          type="search"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder="snapshot, finding, guard..."
        />
      </label>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Seq</th>
              <th>Action</th>
              <th>Actor</th>
              <th>Target</th>
              <th>Time (UTC)</th>
            </tr>
          </thead>
          <tbody>
            {items.map((e) => (
              <tr key={e.seq}>
                <td>{e.seq}</td>
                <td>{e.action}</td>
                <td>{e.actor}</td>
                <td>{e.target}</td>
                <td>{e.at}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
