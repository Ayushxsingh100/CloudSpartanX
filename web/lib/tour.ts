// Whether the tour was closed. This is the one thing the website keeps in the browser: one fixed
// word, never a token or a name. It is kept in IndexedDB.
const DB = "csx-tour";
const STORE = "state";

function open(): Promise<IDBDatabase> {
  return new Promise((done, failed) => {
    const request = indexedDB.open(DB, 1);
    request.onupgradeneeded = () => request.result.createObjectStore(STORE);
    request.onsuccess = () => done(request.result);
    request.onerror = () => failed(request.error);
  });
}

/** True when the tour was closed before. A browser that keeps nothing shows the tour again. */
export async function tourWasClosed(): Promise<boolean> {
  try {
    const db = await open();
    return await new Promise((done) => {
      const request = db.transaction(STORE).objectStore(STORE).get("tour");
      request.onsuccess = () => done(request.result === "closed");
      request.onerror = () => done(false);
    });
  } catch {
    return false;
  }
}

export async function keepTourClosed(): Promise<void> {
  try {
    const db = await open();
    await new Promise<void>((done) => {
      const writing = db.transaction(STORE, "readwrite");
      writing.objectStore(STORE).put("closed", "tour");
      writing.oncomplete = () => done();
      writing.onerror = () => done();
      writing.onabort = () => done();
    });
  } catch {
    // The tour is then closed only until the page is loaded again.
  }
}
