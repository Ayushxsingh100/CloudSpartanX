"use client";

import Link from "next/link";
import { useEffect, useState, type ChangeEvent } from "react";

import { RunDetails } from "@/components/RunDetails";
import {
  formatDate,
  MAX_UPLOAD_BYTES,
  safeFindingSummary,
  safeModelName,
  safeStatus,
  statusLabel,
  validateRunDocument,
  type RunDocument,
  type RunRow,
} from "@/lib/run";
import { getSupabaseClient, isSupabaseConfigured } from "@/lib/supabase";

export default function RunsPage() {
  const configured = isSupabaseConfigured();
  const [authChecked, setAuthChecked] = useState(false);
  const [signedIn, setSignedIn] = useState(false);
  const [runs, setRuns] = useState<RunRow[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [pendingRun, setPendingRun] = useState<RunDocument | null>(null);
  const [uploadError, setUploadError] = useState("");
  const [saving, setSaving] = useState(false);

  async function loadRuns() {
    const supabase = getSupabaseClient();
    if (!supabase) return;
    setLoading(true);
    setError("");
    const { data, error: fetchError } = await supabase
      .from("runs")
      .select("id, created_at, run")
      .order("created_at", { ascending: false });
    setLoading(false);
    if (fetchError) {
      setError(`${fetchError.message}. Reload the page and try again.`);
      return;
    }
    setRuns((data ?? []) as RunRow[]);
  }

  useEffect(() => {
    const supabase = getSupabaseClient();
    if (!supabase) {
      setAuthChecked(true);
      return;
    }
    let active = true;
    supabase.auth.getSession().then(({ data }) => {
      if (!active) return;
      const ok = Boolean(data.session);
      setSignedIn(ok);
      setAuthChecked(true);
      if (ok) {
        void loadRuns();
      }
    });
    const { data: listener } = supabase.auth.onAuthStateChange((_event, session) => {
      if (!active) return;
      const ok = Boolean(session);
      setSignedIn(ok);
      setAuthChecked(true);
      if (ok) {
        void loadRuns();
      } else {
        setRuns([]);
      }
    });
    return () => {
      active = false;
      listener.subscription.unsubscribe();
    };
  }, []);

  async function handleFileChange(event: ChangeEvent<HTMLInputElement>) {
    setUploadError("");
    setPendingRun(null);
    const file = event.target.files?.[0];
    event.target.value = ""; // so the same file can be chosen again
    if (!file) return;
    if (file.size > MAX_UPLOAD_BYTES) {
      setUploadError("File is too large. Choose a run file of 500 KB at most.");
      return;
    }
    try {
      const text = await file.text();
      const parsed: unknown = JSON.parse(text);
      const checked = validateRunDocument(parsed);
      if (!checked.ok) {
        setUploadError(checked.error);
        return;
      }
      setPendingRun(checked.run);
    } catch {
      setUploadError("The selected file is not valid JSON. Choose a file made by `cloudspartanx export`.");
    }
  }

  async function confirmUpload() {
    const supabase = getSupabaseClient();
    if (!supabase || !pendingRun) return;
    setSaving(true);
    setUploadError("");
    const { error: insertError } = await supabase.from("runs").insert({ run: pendingRun });
    setSaving(false);
    if (insertError) {
      setUploadError(`${insertError.message}. Choose the file again and try again.`);
      return;
    }
    setPendingRun(null);
    await loadRuns();
  }

  async function deleteRun(id: string) {
    const supabase = getSupabaseClient();
    if (!supabase) return;
    setError("");
    if (!window.confirm("Delete this run? This cannot be undone.")) return;
    const { error: delError } = await supabase.from("runs").delete().eq("id", id);
    if (delError) {
      setError(`${delError.message}. Reload the page and try again.`);
      return;
    }
    setRuns((prev) => prev.filter((row) => row.id !== id));
  }

  async function signOut() {
    const supabase = getSupabaseClient();
    if (!supabase) return;
    await supabase.auth.signOut();
  }

  if (!configured) {
    return (
      <section className="card">
        <h1>Runs</h1>
        <p className="notice">
          Login is not set up yet. You can still use the demo without an account.
        </p>
      </section>
    );
  }

  if (!authChecked) {
    return (
      <section className="card">
        <h1>Runs</h1>
        <p className="muted">Checking sign-in status...</p>
      </section>
    );
  }

  if (!signedIn) {
    return (
      <section className="card">
        <h1>Runs</h1>
        <p>Please sign in to see and upload your runs.</p>
        <Link href="/login" className="btn btn-primary" style={{ display: "inline-block" }}>
          Go to sign in
        </Link>
      </section>
    );
  }

  return (
    <div className="stack">
      <section className="card">
        <div className="row-between">
          <h1>Your runs</h1>
          <button type="button" className="btn btn-ghost" onClick={signOut}>
            Sign out
          </button>
        </div>

        <label htmlFor="run-upload" className="field-label">
          Upload a run file (made by <span className="mono">cloudspartanx export</span>, under 500 KB)
        </label>
        <input
          id="run-upload"
          type="file"
          accept="application/json,.json"
          onChange={handleFileChange}
        />

        {uploadError ? (
          <p className="notice notice-block" role="alert">
            {uploadError}
          </p>
        ) : null}
      </section>

      {pendingRun ? (
        <section className="card">
          <div className="row-between">
            <h2>Preview before saving</h2>
            <div className="button-row" style={{ margin: 0 }}>
              <button
                type="button"
                className="btn btn-primary"
                disabled={saving}
                onClick={confirmUpload}
              >
                {saving ? "Saving..." : "Confirm and save"}
              </button>
              <button
                type="button"
                className="btn btn-ghost"
                disabled={saving}
                onClick={() => setPendingRun(null)}
              >
                Cancel
              </button>
            </div>
          </div>
          <RunDetails run={pendingRun} />
        </section>
      ) : null}

      <section className="card">
        <h2>Saved runs</h2>
        {error ? (
          <p className="notice notice-block" role="alert">
            {error}
          </p>
        ) : null}
        {loading ? (
          <p className="muted">Loading runs...</p>
        ) : runs.length === 0 ? (
          <p className="muted">No runs uploaded yet.</p>
        ) : (
          <div className="table-wrap">
            <table className="run-table">
              <thead>
                <tr>
                  <th>Problem</th>
                  <th>Status</th>
                  <th>Model</th>
                  <th>Date</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {runs.map((row) => {
                  const status = statusLabel(safeStatus(row.run));
                  return (
                    <tr key={row.id}>
                      <td>
                        <Link href={`/runs/view?id=${encodeURIComponent(row.id)}`}>
                          {safeFindingSummary(row.run)}
                        </Link>
                      </td>
                      <td>
                        <span className={`badge badge-${status.tone}`}>{status.label}</span>
                      </td>
                      <td>{safeModelName(row.run)}</td>
                      <td>{formatDate(row.created_at)}</td>
                      <td>
                        <button
                          type="button"
                          className="btn btn-danger"
                          onClick={() => void deleteRun(row.id)}
                        >
                          Delete
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
