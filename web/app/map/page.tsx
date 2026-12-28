import { ExampleBanner } from "@/components/ExampleBanner";
import { EXAMPLE_GRAPH_EDGES, EXAMPLE_GRAPH_NODES } from "@/lib/platformData";

export default function MapPage() {
  const byKey = Object.fromEntries(EXAMPLE_GRAPH_NODES.map((n) => [n.key, n]));

  return (
    <section>
      <h1>Dependency Map</h1>
      <ExampleBanner />
      <svg
        width="680"
        height="240"
        viewBox="0 0 680 240"
        role="img"
        aria-label="Resource dependency map"
        style={{ border: "1px solid #cbd5e1", borderRadius: "8px", maxWidth: "100%" }}
      >
        {EXAMPLE_GRAPH_EDGES.map((e) => {
          const a = byKey[e.from];
          const b = byKey[e.to];
          if (!a || !b) return null;
          return (
            <line
              key={`${e.from}-${e.to}`}
              x1={a.x}
              y1={a.y}
              x2={b.x}
              y2={b.y}
              stroke={e.confidence === "unknown" ? "#d97706" : "#334155"}
              strokeWidth="2"
              strokeDasharray={e.confidence === "unknown" ? "6 4" : undefined}
            />
          );
        })}
        {EXAMPLE_GRAPH_NODES.map((n) => (
          <g key={n.key}>
            <rect
              x={n.x - 56}
              y={n.y - 18}
              width="112"
              height="36"
              rx="6"
              fill={n.kind === "unknown" ? "#fef3c7" : "#f1f5f9"}
              stroke={n.kind === "unknown" ? "#d97706" : "#0f172a"}
            />
            <text x={n.x} y={n.y + 5} textAnchor="middle" fontSize="12" fill="#0f172a">
              {n.label}
            </text>
          </g>
        ))}
      </svg>

      <h2>List View</h2>
      <ul>
        {EXAMPLE_GRAPH_EDGES.map((e) => (
          <li key={`${e.from}-${e.to}-list`}>
            {e.from} → {e.to} ({e.type}, <strong>{e.confidence}</strong>)
          </li>
        ))}
      </ul>
    </section>
  );
}
