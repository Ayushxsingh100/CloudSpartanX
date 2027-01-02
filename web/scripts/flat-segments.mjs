// On Windows the static export of Next.js writes "__next.page/__PAGE__.txt" where the website asks
// for "__next.page.__PAGE__.txt". This gives the files the names that are asked for.
import { copyFileSync, readdirSync } from "node:fs";
import { join, relative, sep } from "node:path";

function files(folder) {
  return readdirSync(folder, { withFileTypes: true }).flatMap((entry) => {
    const path = join(folder, entry.name);
    return entry.isDirectory() ? files(path) : [path];
  });
}

for (const file of files("out")) {
  const parts = relative("out", file).split(sep);
  const start = parts.findIndex((p, i) => p.startsWith("__next.") && i < parts.length - 1);
  if (start >= 0) {
    copyFileSync(file, join("out", ...parts.slice(0, start), parts.slice(start).join(".")));
  }
}
