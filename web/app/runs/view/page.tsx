"use client";

import Link from "next/link";
import { Suspense, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";

import { RunDetails } from "@/components/RunDetails";
import { validateRunDocument, type RunDocument } from "@/lib/run";
import { getSupabaseClient, isSupabaseConfigured } from "@/lib/supabase";

function RunViewContent() {
  const searchParams = useSearchParams();
  const id = searchParams.get("id") ?? "";
  const configured = isSupabaseConfigured();

  const [state, setState] = useState<
    | { kind: "loading" }
    | { kind: "unconfigured" }
    | { kind: "signed_out" }
    | { kind: "error"; message: string }
    | { kind: "ready"; run: RunDocument }
  >(configured ? { kind: "loading" } : { kind: "unconfigured" });

  useEffect(() => {
    const supabase = getSupabaseClient();
    if (!supabase) {
      setState({ kind: "unconfigured" });
      return;
    }
    if (!id.trim()) {
      setState({ kind: "error", message: "No run id was provided." });
      return;
    }

    let active = true;
    (async () => {
      const { data: sessionData } = await supabase.auth.getSession();
      if (!active) return;
      if (!sessionData.session) {
        setState({ kind: "signed_out" });
        return;
      }
      const { data, error } = await supabase
        .from("runs")
        .select("run")
        .eq("id", id)
        .single();
      if (!active) return;
      if (error || !data) {
        setState({ kind: "error", message: error?.message ?? "Run not found." });
        return;
      }
      const checked = validateRunDocument(data.run);
      if (!checked.ok) {
        setState({ kind: "error", message: `Run data is invalid: ${checked.error}` });
        return;
      }
      setState({ kind: "ready", run: checked.run });
    })();

    return () => {
      active = false;
    };
  }, [id]);

  if (state.kind === "unconfigured") {
    return (
      <section className="card">
        <h1>Run details</h1>
        <p className="notice">Login is not set up yet.</p>
      </section>
    );
  }
  if (state.kind === "loading") {
    return (
      <section className="card">
        <h1>Run details</h1>
        <p className="muted">Loading run...</p>
      </section>
    );
  }
  if (state.kind === "signed_out") {
    return (
      <section className="card">
        <h1>Run details</h1>
        <p>Please sign in to view this run.</p>
        <Link href="/login" className="btn btn-primary" style={{ display: "inline-block" }}>
          Go to sign in
        </Link>
      </section>
    );
  }
  if (state.kind === "error") {
    return (
      <section className="card">
        <h1>Run details</h1>
        <p className="notice notice-block">{state.message}</p>
        <Link href="/runs">Back to runs</Link>
      </section>
    );
  }
  return (
    <div className="stack">
      <p>
        <Link href="/runs">← Back to runs</Link>
      </p>
      <RunDetails run={state.run} />
    </div>
  );
}

export default function RunViewPage() {
  return (
    <Suspense
      fallback={
        <section className="card">
          <h1>Run details</h1>
          <p className="muted">Loading run...</p>
        </section>
      }
    >
      <RunViewContent />
    </Suspense>
  );
}
