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
      <strong>Example data:</strong> this page is a preview. The values below are built-in examples,
      not your AWS account.
    </div>
  );
}
