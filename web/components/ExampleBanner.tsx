"use client";

import { isExampleMode } from "@/lib/platformData";

export function ExampleBanner() {
  if (!isExampleMode()) {
    return null;
  }
  return (
    <div
      role="status"
      style={{
        border: "1px solid #d97706",
        background: "#fef3c7",
        color: "#92400e",
        padding: "0.6rem 0.9rem",
        borderRadius: "6px",
        marginBottom: "1rem",
        fontSize: "0.9rem",
      }}
    >
      <strong>Example data:</strong> <code>NEXT_PUBLIC_API_URL</code> is not set. Values below are
      built-in simulated examples, not a real AWS account.
    </div>
  );
}
