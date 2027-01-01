// Packs the real checker and the demo code into public/checker.json for the browser.
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join, posix, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";

const web = join(dirname(fileURLToPath(import.meta.url)), "..");
const repo = join(web, "..");
const read = (path) => readFileSync(path, "utf8").replaceAll("\r\n", "\n");
const files = {};

function addFolder(root, folder) {
  const entries = readdirSync(join(root, folder), { withFileTypes: true });
  for (const entry of entries) {
    const path = join(root, folder, entry.name);
    if (entry.isDirectory() && entry.name !== "__pycache__") {
      addFolder(root, join(folder, entry.name));
    } else if (entry.isFile() && !/\.(pyc|md)$/.test(entry.name)) {
      files[relative(root, path).split(sep).join(posix.sep)] = read(path);
    }
  }
}

addFolder(join(repo, "engine"), "core");
addFolder(join(repo, "engine"), "evidence");
const modules = [
  "__init__", "azure_check", "azure_checks", "gcp_check", "gcp_checks", "capacity", "change_rules", "checker", "clock", "cost", "direction_rules",
  "engine_view", "expand", "pass_table", "rules", "safe_directions", "source_copy",
];
for (const name of modules) {
  files[`cloudspartanx/${name}.py`] = read(join(repo, "src", "cloudspartanx", `${name}.py`));
}
const prices = "cloudspartanx/data/prices_us_east_1.json";
files[prices] = read(join(repo, "src", prices));
files["driver.py"] = read(join(web, "checker", "driver.py"));

const demo = read(join(repo, "demo", "terraform", "main.tf"));
mkdirSync(join(web, "public"), { recursive: true });
writeFileSync(join(web, "public", "checker.json"), JSON.stringify({ files, demo }));
console.log(`checker.json: ${Object.keys(files).length} files`);
