// Web Worker: loads Python once, then answers {id, old, new} with {id, report} or {id, error}.
const PYODIDE = "https://cdn.jsdelivr.net/pyodide/v0.27.7/full/";
importScripts(`${PYODIDE}pyodide.js`);

async function start() {
  const [python, bundle] = await Promise.all([
    loadPyodide({ indexURL: PYODIDE }),
    fetch("/checker.json").then((answer) => {
      if (!answer.ok) throw new Error("the checker could not be loaded");
      return answer.json();
    }),
  ]);
  await python.loadPackage("sqlite3");
  for (const [path, text] of Object.entries(bundle.files)) {
    const full = `/app/${path}`;
    python.FS.mkdirTree(full.slice(0, full.lastIndexOf("/")));
    python.FS.writeFile(full, text);
  }
  python.runPython("import sys; sys.path.insert(0, '/app')");
  return python.runPython("from driver import check_texts; check_texts");
}

const ready = start();
ready.then(
  () => postMessage({ ready: true }),
  (error) => postMessage({ failed: String(error) }),
);

onmessage = async ({ data }) => {
  try {
    const check = await ready;
    postMessage({ id: data.id, report: JSON.parse(check(data.old, data.new)) });
  } catch (error) {
    postMessage({ id: data.id, error: String(error) });
  }
};
