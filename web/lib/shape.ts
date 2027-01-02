// Small checks for the shape of an API answer. A wrong shape is an error and never a guess.

export type Read<T> = (value: unknown, at: string) => T;

export class ShapeError extends Error {}

function wrong(at: string, wanted: string): never {
  throw new ShapeError(
    `The API gave an answer that this page does not know: ${at} is not ${wanted}. ` +
      "Reload the page. If it happens again, update the website and the API to the same version."
  );
}

export const text: Read<string> = (v, at) => (typeof v === "string" ? v : wrong(at, "a text"));

export const flag: Read<boolean> = (v, at) => (typeof v === "boolean" ? v : wrong(at, "yes or no"));

export const count: Read<number> = (v, at) =>
  typeof v === "number" && Number.isFinite(v) ? v : wrong(at, "a number");

export const time: Read<string> = (v, at) =>
  typeof v === "string" && !Number.isNaN(Date.parse(v)) ? v : wrong(at, "a time");

export function oneOf<const T extends string>(...allowed: T[]): Read<T> {
  return (v, at) => (allowed.includes(v as T) ? (v as T) : wrong(at, "a known word"));
}

export function maybe<T>(read: Read<T>): Read<T | null> {
  return (v, at) => (v === null ? null : read(v, at));
}

export function list<T>(read: Read<T>): Read<T[]> {
  return (v, at) =>
    Array.isArray(v) ? v.map((item, n) => read(item, `${at}[${n}]`)) : wrong(at, "a list");
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

export function record<T>(read: Read<T>): Read<Record<string, T>> {
  return (v, at) =>
    isRecord(v)
      ? Object.fromEntries(Object.entries(v).map(([k, item]) => [k, read(item, `${at}.${k}`)]))
      : wrong(at, "a group of values");
}

export function shape<T extends Record<string, Read<unknown>>>(
  fields: T
): Read<{ [K in keyof T]: ReturnType<T[K]> }> {
  return (v, at) => {
    if (!isRecord(v)) return wrong(at, "a group of values");
    const out = Object.entries(fields).map(([k, read]) => [k, read(v[k], `${at}.${k}`)]);
    return Object.fromEntries(out) as { [K in keyof T]: ReturnType<T[K]> };
  };
}

export const anything: Read<unknown> = (v) => v;
export const nothing: Read<null> = () => null;
