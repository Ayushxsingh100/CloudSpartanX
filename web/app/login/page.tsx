"use client";

import { useState } from "react";

import { getSupabaseClient, isSupabaseConfigured } from "@/lib/supabase";

export default function LoginPage() {
  const configured = isSupabaseConfigured();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function signInWithGitHub() {
    const supabase = getSupabaseClient();
    if (!supabase) {
      return;
    }
    setBusy(true);
    setError("");
    const redirectTo = `${window.location.origin}/runs`;
    const { error: authError } = await supabase.auth.signInWithOAuth({
      provider: "github",
      options: { redirectTo },
    });
    if (authError) {
      setError(`${authError.message}. Press the button to try again.`);
      setBusy(false);
    }
  }

  return (
    <section className="card">
      <h1>Sign in</h1>
      <p>Sign in with GitHub to view and upload your own CloudSpartanX runs.</p>

      {!configured ? (
        <p className="notice">
          Login is not set up yet. You can still use the demo without an account.
        </p>
      ) : (
        <div className="button-row">
          <button
            type="button"
            className="btn btn-primary"
            disabled={busy}
            onClick={signInWithGitHub}
          >
            {busy ? "Redirecting..." : "Sign in with GitHub"}
          </button>
        </div>
      )}

      {error ? (
        <p className="notice notice-block" role="alert">
          Could not sign in: {error}
        </p>
      ) : null}
    </section>
  );
}
