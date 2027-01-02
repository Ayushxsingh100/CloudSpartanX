// The only place that talks to the CloudSpartanX API. Without an address it answers from
// data/example-api.json, which are real answers of the API (see tools/example_project.py).

import { safeApiUrl } from "@/lib/platform";
import { list, maybe, shape, text, type Read } from "@/lib/shape";
import { getSupabaseClient } from "@/lib/supabase";

const RAW_URL = (process.env.NEXT_PUBLIC_API_URL ?? "").trim();
const API_URL = safeApiUrl(RAW_URL);
const MAX_ITEMS = 1000;

export const isExample = RAW_URL === "";

export class ApiError extends Error {
  constructor(
    readonly kind: "sign_in" | "no_access" | "other",
    message: string
  ) {
    super(message);
  }
}

// The token lives only in this variable. A reload of the page forgets it.
let typedToken = "";

export function setTypedToken(token: string): void {
  typedToken = token.trim();
}

export function hasTypedToken(): boolean {
  return typedToken !== "";
}

async function bearer(): Promise<string> {
  if (typedToken) return typedToken;
  const session = await getSupabaseClient()?.auth.getSession();
  return session?.data.session?.access_token ?? "";
}

interface Example {
  made_at: string;
  answers: Record<string, unknown>;
}

async function example(): Promise<Example> {
  return (await import("@/data/example-api.json")).default as Example;
}

/** The time that ages are counted from. The example stays as old as on the day it was made. */
export async function currentTime(): Promise<number> {
  return isExample ? Date.parse((await example()).made_at) : Date.now();
}

/** What the server said, and then what the person can do now. */
function withNext(said: string, status: number): string {
  const next =
    status === 403 || status === 404
      ? "Choose another project, or ask an Administrator of the project."
      : status === 409
        ? "Reload the page and try again."
        : status === 413
          ? "Send something smaller."
          : status === 400 || status === 422
            ? "Correct what you entered and try again."
            : status >= 500
              ? "Try again. If it happens again, tell the person who runs the server."
              : "Reload the page and try again.";
  const text = said.trim();
  return `${/[.!?]$/.test(text) ? text : `${text}.`} ${next}`;
}

export async function call<T>(
  path: string,
  read: Read<T>,
  options: { method?: string; body?: unknown; signal?: AbortSignal } = {}
): Promise<T> {
  const method = options.method ?? "GET";
  if (isExample) {
    const answers = (await example()).answers;
    if (method !== "GET") throw new ApiError("other", "The example cannot be changed. To change things, start the product and sign in.");
    if (!(path in answers)) throw new ApiError("other", "The example does not have this part. Choose another page.");
    return read(answers[path], "answer");
  }
  if (API_URL === null) {
    throw new ApiError("other", 
      "NEXT_PUBLIC_API_URL must be an https address, or http on this computer. Correct it and " +
        "build the website again."
    );
  }
  const token = await bearer();
  if (!token) throw new ApiError("sign_in", "Sign in to see your project.");
  let answer: Response;
  try {
    answer = await fetch(API_URL + path, {
      method,
      headers: {
        Authorization: `Bearer ${token}`,
        ...(options.body === undefined ? {} : { "Content-Type": "application/json" }),
      },
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
      signal: options.signal,
      cache: "no-store",
      credentials: "omit",
      redirect: "error",
      referrerPolicy: "no-referrer",
    });
  } catch (error) {
    if (options.signal?.aborted) throw error;
    throw new ApiError("other", 
      "The API does not answer. Check that it runs and that CSX_CORS_ORIGINS holds the address " +
        "of this website."
    );
  }
  if (answer.status === 204) return read(null, "answer");
  const data: unknown = await answer.json().catch(() => null);
  if (answer.ok) return read(data, "answer");
  const problem = (data ?? {}) as { title?: unknown; detail?: unknown };
  const said = [problem.detail, problem.title].find((t) => typeof t === "string" && t !== "");
  if (answer.status === 401) {
    throw new ApiError("sign_in", "Your sign-in is not valid or has ended. Sign in again.");
  }
  if (answer.status === 403 || answer.status === 404) {
    throw new ApiError(
      "no_access",
      withNext(
        typeof said === "string" && !["Forbidden", "Not found"].includes(said)
          ? said
          : "This does not exist, or your role may not see or do it.",
        answer.status
      )
    );
  }
  if (answer.status === 429) throw new ApiError("other", "Too many requests. Wait a minute, then try again.");
  throw new ApiError(
    "other",
    withNext(typeof said === "string" ? said : `The API said ${answer.status}.`, answer.status)
  );
}

export interface Items<T> {
  items: T[];
  /** True if there is more than what was read. Then a count is only "at least". */
  more: boolean;
}

/** Read a list to its end, but not more than 1000 lines. */
export async function callAll<T>(path: string, read: Read<T>, signal?: AbortSignal): Promise<Items<T>> {
  const page = shape({ items: list(read), next_cursor: maybe(text) });
  const items: T[] = [];
  let cursor = "";
  do {
    const next = cursor ? `&cursor=${encodeURIComponent(cursor)}` : "";
    const got = await call(`${path}${path.includes("?") ? "&" : "?"}limit=100${next}`, page, { signal });
    items.push(...got.items);
    cursor = got.next_cursor ?? "";
  } while (cursor && items.length < MAX_ITEMS);
  return { items, more: cursor !== "" };
}

export function callItems<T>(path: string, read: Read<T>, signal?: AbortSignal): Promise<T[]> {
  return call(path, shape({ items: list(read) }), { signal }).then((a) => a.items);
}
