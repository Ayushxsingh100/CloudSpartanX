"use client";

import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { Suspense, useCallback, useEffect, useState, type ReactNode } from "react";

import {
  ApiError,
  call,
  callAll,
  currentTime,
  hasTypedToken,
  isExample,
  setTypedToken,
} from "@/lib/api";
import {
  buildCsv,
  canTriage,
  canUpload,
  canWrite,
  readMe,
  readProject,
  type Label,
  type Me,
  type Project,
} from "@/lib/platform";

export type Load<T> =
  | { state: "loading" }
  | { state: "error"; error: Error }
  | { state: "ready"; data: T };

/** Load data for a page. A changed key or `again()` loads it anew, and an old answer is dropped. */
export function useLoad<T>(key: string, load: (signal: AbortSignal) => Promise<T>) {
  const [turn, setTurn] = useState(0);
  const [got, setGot] = useState<{ key: string; value: Load<T> } | null>(null);
  useEffect(() => {
    const stop = new AbortController();
    load(stop.signal).then(
      (data) => !stop.signal.aborted && setGot({ key, value: { state: "ready", data } }),
      (error: Error) => !stop.signal.aborted && setGot({ key, value: { state: "error", error } })
    );
    return () => stop.abort();
    // The key names everything that the loader depends on.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, turn]);
  const value: Load<T> = got?.key === key ? got.value : { state: "loading" };
  return { value, again: useCallback(() => setTurn((n) => n + 1), []) };
}

export function Problem({ error }: { error: Error }) {
  const title =
    error instanceof ApiError && error.kind === "no_access" ? "No access" : "This did not work";
  return (
    <div className="notice notice-block" role="alert">
      <strong>{title}.</strong> {error.message}
    </div>
  );
}

export function Loaded<T>({ value, children }: { value: Load<T>; children: (data: T) => ReactNode }) {
  if (value.state === "loading") return <p role="status">Loading…</p>;
  if (value.state === "error") return <Problem error={value.error} />;
  return <>{children(value.data)}</>;
}

export function Badge({ word, tone }: Label) {
  return <span className={`badge badge-${tone}`}>{word}</span>;
}

/** Runs one change on the server, and shows that it runs or why it was refused. */
export function useAction(done: () => void) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  async function run(work: () => Promise<unknown>): Promise<void> {
    setBusy(true);
    setError(null);
    try {
      await work();
      done();
    } catch (e) {
      setError(e as Error);
    } finally {
      setBusy(false);
    }
  }
  return { busy, run, problem: error ? <Problem error={error} /> : null };
}

export function ExportButtons({ name, rows }: { name: string; rows: (string | number)[][] }) {
  function save() {
    const url = URL.createObjectURL(
      new Blob(["\ufeff", buildCsv(rows)], { type: "text/csv;charset=utf-8" })
    );
    const a = document.createElement("a");
    a.href = url;
    a.download = `cloudspartanx-${isExample ? "example-" : ""}${name}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  }
  return (
    <div className="button-row no-print">
      <button type="button" className="btn" onClick={save}>
        Save as CSV
      </button>
      <button type="button" className="btn" onClick={() => window.print()}>
        Print
      </button>
    </div>
  );
}

export function Choice({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: string;
  options: readonly (string | readonly [string, string])[];
  onChange: (value: string) => void;
}) {
  return (
    <label className="choice">
      {label}
      <select value={value} onChange={(e) => onChange(e.target.value)}>
        {options.map((o) => {
          const [id, word] = typeof o === "string" ? [o, o] : o;
          return (
            <option key={id} value={id}>
              {word}
            </option>
          );
        })}
      </select>
    </label>
  );
}

export interface PlatformContext {
  me: Me;
  project: Project;
  now: number;
  base: string;
  /** May this person change something here? The server decides in any case. */
  writes: boolean;
  /** May this person suppress findings and write guard rules? */
  triage: boolean;
  /** May this person say that a fix is merged? */
  uploads: boolean;
  param: (name: string) => string;
  setParams: (changes: Record<string, string>) => void;
  /** An address in this project. Only IDs and filters go into an address. */
  to: (page: string, params?: Record<string, string>) => string;
}

const PAGES = [
  ["/dashboard", "Dashboard"],
  ["/resources", "Resources"],
  ["/findings", "Findings"],
  ["/map", "Map"],
  ["/guard", "Guard rules"],
  ["/approvals", "Fixes"],
  ["/history", "History"],
  ["/settings", "Settings"],
] as const;

function SignIn({ error, done }: { error: Error; done: () => void }) {
  return (
    <section className="card">
      <h2>Sign in</h2>
      <p>{error.message}</p>
      <p>
        <Link href="/login">Sign in with GitHub</Link>, or use an API token:
      </p>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          const input = e.currentTarget.elements.namedItem("token") as HTMLInputElement;
          setTypedToken(input.value);
          input.value = "";
          done();
        }}
      >
        <label className="field-label" htmlFor="token">
          API token
        </label>
        <input id="token" name="token" type="password" autoComplete="off" required placeholder="csx_…" />
        <p className="muted">
          The token stays in the memory of this page only. After a reload you type it again.
        </p>
        <button type="submit" className="btn btn-primary">
          Use this token
        </button>
      </form>
    </section>
  );
}

function Inside({ title, children }: { title: string; children: (c: PlatformContext) => ReactNode }) {
  const params = useSearchParams();
  const router = useRouter();
  const path = usePathname();
  const wanted = params.get("project") ?? "";
  const { value, again } = useLoad("start", async (signal) => ({
    me: await call("/v1/me", readMe, { signal }),
    projects: await callAll("/v1/projects", readProject, signal),
    now: await currentTime(),
  }));

  function setParams(changes: Record<string, string>) {
    const next = new URLSearchParams(params.toString());
    for (const [k, v] of Object.entries(changes)) {
      if (v) next.set(k, v);
      else next.delete(k);
    }
    router.replace(`${path}?${next}`, { scroll: false });
  }

  const project =
    value.state !== "ready"
      ? undefined
      : wanted
        ? value.data.projects.items.find((p) => p.id === wanted)
        : value.data.projects.items[0];
  const to = (page: string, more: Record<string, string> = {}) =>
    `${page}?${new URLSearchParams({ ...(project ? { project: project.id } : {}), ...more })}`;

  let body: ReactNode;
  if (value.state === "loading") body = <p role="status">Loading…</p>;
  else if (value.state === "error") {
    const signIn = value.error instanceof ApiError && value.error.kind === "sign_in";
    body = signIn ? <SignIn error={value.error} done={again} /> : <Problem error={value.error} />;
  } else if (value.data.projects.items.length === 0) {
    body = <NewProject done={again} />;
  } else if (project === undefined) {
    body = (
      <p className="notice">
        This project does not exist, or you are not a member. <Link href={path}>Show my projects</Link>
      </p>
    );
  } else {
    body = children({
      me: value.data.me,
      project,
      now: value.data.now,
      base: `/v1/projects/${project.id}`,
      writes: canWrite(project.role) && !isExample,
      triage: canTriage(project.role) && !isExample,
      uploads: canUpload(project.role) && !isExample,
      param: (name) => params.get(name) ?? "",
      setParams,
      to,
    });
  }

  return (
    <div className="stack">
      <nav aria-label="Project pages" className="tabs no-print">
        {PAGES.map(([href, word]) => (
          <Link key={href} href={to(href)} aria-current={href === path ? "page" : undefined}>
            {word}
          </Link>
        ))}
      </nav>
      {isExample ? (
        <div role="status" className="notice notice-warn">
          <strong>Example data.</strong> This is not your AWS account. These are saved answers of
          the program for a simulated account, and nothing can be changed here.
        </div>
      ) : null}
      <div className="row-between">
        <h1>{title}</h1>
        <div className="row-between no-print">
          {value.state === "ready" && project && value.data.projects.items.length > 1 ? (
            <Choice
              label="Project"
              value={project.id}
              options={value.data.projects.items.map((p) => [p.id, p.name] as const)}
              onChange={(id) => router.replace(`${path}?project=${id}`)}
            />
          ) : project ? (
            <span className="muted">Project: {project.name}</span>
          ) : null}
          {hasTypedToken() && value.state === "ready" ? (
            <button
              type="button"
              className="btn btn-ghost"
              onClick={() => {
                setTypedToken("");
                again();
              }}
            >
              Forget token
            </button>
          ) : null}
        </div>
      </div>
      {body}
    </div>
  );
}

function NewProject({ done }: { done: () => void }) {
  const [name, setName] = useState("");
  const action = useAction(done);
  return (
    <section className="card">
      <h2>No project yet</h2>
      <p>Make your first project. Then upload a scan with `cloudspartanx upload`.</p>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void action.run(() =>
            call("/v1/projects", readProject, { method: "POST", body: { name: name.trim() } })
          );
        }}
      >
        <label className="field-label" htmlFor="project-name">
          Name
        </label>
        <input
          id="project-name"
          required
          maxLength={120}
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        <div className="button-row">
          <button type="submit" className="btn btn-primary" disabled={action.busy}>
            Make project
          </button>
        </div>
      </form>
      {action.problem}
    </section>
  );
}

/** The frame of all project pages: menu, example note, sign-in, project choice and errors. */
export function PlatformPage(props: {
  title: string;
  children: (c: PlatformContext) => ReactNode;
}) {
  return (
    <Suspense fallback={<p role="status">Loading…</p>}>
      <Inside {...props} />
    </Suspense>
  );
}
