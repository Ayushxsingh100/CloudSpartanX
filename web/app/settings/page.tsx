"use client";

import { useState } from "react";

import { ExampleBanner } from "@/components/ExampleBanner";

export default function SettingsPage() {
  // Token is held strictly in React memory — NEVER written to localStorage.
  const [sessionToken, setSessionToken] = useState("");

  return (
    <section>
      <h1>Settings</h1>
      <ExampleBanner />
      <div className="card">
        <h2>Local API Token (Memory Only)</h2>
        <p>Tokens are never saved to localStorage, URLs, or logs.</p>
        <input
          type="password"
          value={sessionToken}
          onChange={(e) => setSessionToken(e.target.value)}
          placeholder="csx_..."
        />
      </div>
      <div className="card" style={{ marginTop: "1rem" }}>
        <h2>What is stored</h2>
        <ul>
          <li>Allowed resource metadata only (no secrets, no Lambda env vars, no policy text).</li>
          <li>Random internal user ID and display name (no email address).</li>
          <li>API tokens stored only as SHA-256 hashes (max 90 days).</li>
        </ul>
      </div>
    </section>
  );
}
