"""Play many people at once against a running API, and check every answer (Phase 27).

    python tools/load.py --api http://127.0.0.1:8000 --database <owner address> --seconds 600

The API and at least one worker run already. ``--database`` is the address of the owner of the
database: the people and their tokens are made with it. Use it only with a local database: it
leaves a new project behind.
"""

from __future__ import annotations

import argparse
import json
import random
import statistics
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Final

from speed import made_up

from cloudspartanx.code_bundle import bundle_hash
from cloudspartanx_api.admin import create_user

OLD: Final = {"main.tf": 'resource "aws_vpc" "a" {\n  cidr_block = "10.0.0.0/16"\n}\n'}
SMALL_ACCOUNT: Final = "e" * 64
# A person waits this long between two requests: under the limit of 120 in a minute.
PACE: Final = 0.7
# What people do, and how often among 100 times.
ACTIONS: Final = (("list", 50), ("detail", 35), ("upload", 10), ("check", 3), ("approval", 2))


class Wrong(Exception):
    """An answer that is not what it must be."""


class Run:
    def __init__(self, api: str) -> None:
        self.api = api.rstrip("/")
        self.lock = threading.Lock()
        self.times: dict[str, list[float]] = {}
        self.wrong: list[str] = []
        self.errors_5xx = 0
        self.done = {"upload": 0, "check": 0, "approval": 0}
        self.clock = datetime.now(UTC) - timedelta(hours=1)

    def call(
        self, kind: str, token: str, method: str, path: str, body: Any = None, want: int = 200
    ) -> Any:
        time.sleep(PACE)
        request = urllib.request.Request(
            self.api + path,
            data=json.dumps(body).encode() if body is not None else None,
            method=method,
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        )
        start = time.perf_counter()
        try:
            with urllib.request.urlopen(request, timeout=120) as answer:
                status, raw = answer.status, answer.read()
        except urllib.error.HTTPError as exc:
            status, raw = exc.code, exc.read()
        except OSError as exc:
            status, raw = 0, type(exc).__name__.encode()
        took = time.perf_counter() - start
        with self.lock:
            self.times.setdefault(kind, []).append(took)
            if status >= 500:
                self.errors_5xx += 1
        if status != want:
            raise Wrong(f"{kind}: {method} {path.split('?')[0]} gave {status} {raw[:160]!r}")
        return json.loads(raw) if raw else None

    def moment(self) -> str:
        """A time that is later than every one before it, and not in the future."""
        with self.lock:
            self.clock += timedelta(milliseconds=50)
            return self.clock.isoformat()


def _need(good: bool, words: str) -> None:
    if not good:
        raise Wrong(words)


def _pages(run: Run, token: str, path: str) -> list[dict[str, Any]]:
    """Every item of a list, page after page."""
    items: list[dict[str, Any]] = []
    cursor = ""
    while True:
        page = run.call("count", token, "GET", path + cursor)
        items += page["items"]
        if not page["next_cursor"]:
            return items
        cursor = f"&cursor={page['next_cursor']}"


def _small_snapshot(run: Run) -> dict[str, Any]:
    """An upload of another account and region, so the large one stays as it is."""
    return {
        "schema": "cloudspartanx-snapshot-1",
        "captured_at": run.moment(),
        "account_hash": SMALL_ACCOUNT,
        "account_last4": "7777",
        "region": "eu-west-1",
        "coverage": {"ec2:vpcs": "complete"},
        "resources": [],
        "not_checked": [],
        "findings": [],
    }


def _check(run: Run, token: str, base: str) -> tuple[str, dict[str, str]]:
    """One check, until the worker has done it. Every check has its own content."""
    new = {"main.tf": OLD["main.tf"] + f"# {uuid.uuid4().hex}\n"}
    files = {"old_files": OLD, "new_files": new}
    job = run.call("check", token, "POST", f"{base}/checks", files, 202)["id"]
    for _ in range(300):
        state = run.call("check wait", token, "GET", f"{base}/jobs/{job}")
        if state["status"] == "done":
            outcome = str(state["result"]["outcome"]).lower()
            _need(outcome == "pass", f"the check of a comment gave {outcome}")
            with run.lock:
                run.done["check"] += 1
            return job, new
        _need(state["status"] in ("queued", "running"), f"the job is {state['status']}")
        time.sleep(1.0)
    raise Wrong("a check did not end in 5 minutes")


def person(run: Run, number: int, tokens: list[str], base: str, keys: set[str], end: float) -> None:
    token, other = tokens[number], tokens[(number + 1) % len(tokens)]
    pick = random.Random(number)
    names, weights = zip(*ACTIONS, strict=True)
    finding_ids: list[str] = []
    while time.monotonic() < end:
        action = pick.choices(names, weights)[0]
        try:
            if action == "list":
                page = run.call("list", token, "GET", f"{base}/resources?limit=50")
                _need(len(page["items"]) == 50, "a page of resources is not full")
                _need({i["resource_key"] for i in page["items"]} <= keys, "a foreign resource")
                page = run.call("list", token, "GET", f"{base}/findings?limit=50")
                _need(all(i["resource_key"] in keys for i in page["items"]), "a foreign finding")
                finding_ids = [i["id"] for i in page["items"]]
            elif action == "detail" and finding_ids:
                wanted = pick.choice(finding_ids)
                found = run.call("detail", token, "GET", f"{base}/findings/{wanted}")
                _need(found["id"] == wanted and found["resource_key"] in keys, "another finding")
            elif action == "upload":
                run.call("upload", token, "POST", f"{base}/snapshots", _small_snapshot(run), 201)
                with run.lock:
                    run.done["upload"] += 1
            elif action == "check":
                _check(run, token, base)
            elif action == "approval":
                job, new = _check(run, token, base)
                body = {
                    "job_id": job,
                    "resource": f"aws_vpc.{uuid.uuid4().hex}",
                    "change_kind": "note",
                    "before_hash": bundle_hash(OLD),
                    "after_hash": bundle_hash(new),
                }
                fix = run.call("fix", token, "POST", f"{base}/fixes", body, 201)
                decision = {
                    "version_hash": fix["version_hash"],
                    "decision": "approved",
                    "reason": "Looks right.",
                }
                path = f"{base}/fixes/{fix['id']}/decision"
                made = run.call("approval", other, "POST", path, decision)
                _need(made["state"] == "approved", f"the fix is {made['state']}")
                with run.lock:
                    run.done["approval"] += 1
        except Wrong as exc:
            with run.lock:
                run.wrong.append(str(exc))
        except (KeyError, TypeError, ValueError) as exc:
            with run.lock:
                run.wrong.append(f"{action}: an answer of an unknown shape ({type(exc).__name__})")


def play(api: str, database: str, people: int, seconds: float, resources: int) -> dict[str, Any]:
    run = Run(api)
    users = [create_user(database, f"Load person {n}") for n in range(people)]
    tokens = [token for _, token in users]
    project = run.call("setup", tokens[0], "POST", "/v1/projects", {"name": "load"}, 201)["id"]
    base = f"/v1/projects/{project}"
    for user_id, _ in users[1:]:
        member = {"user_id": user_id, "role": "owner"}
        run.call("setup", tokens[0], "PUT", f"{base}/members/{user_id}", member)
    snapshot = made_up(resources, datetime.now(UTC) - timedelta(hours=2))
    snapshot["findings"] = [
        {
            "resource_key": r["key"],
            "rule": "RDS_NOT_ENCRYPTED",
            "cause": "load",
            "severity": "High",
            "required_reads": ["rds:db_instances"],
        }
        for r in snapshot["resources"]
        if ":db_instance:" in r["key"]
    ]
    run.call("setup", tokens[0], "POST", f"{base}/snapshots", snapshot, 201)
    keys = {r["key"] for r in snapshot["resources"]}

    def numbers(token: str) -> dict[str, int]:
        return {
            "resources": len(_pages(run, token, f"{base}/resources?limit=100")),
            "findings": len(_pages(run, token, f"{base}/findings?limit=100")),
            "fixes": len(_pages(run, token, f"{base}/fixes?limit=100")),
        }

    before = numbers(tokens[0])
    _need(before["resources"] == len(keys), f"{before['resources']} resources, not {len(keys)}")
    end = time.monotonic() + seconds
    threads = [
        threading.Thread(target=person, args=(run, n, tokens, base, keys, end))
        for n in range(people)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    time.sleep(2)
    after = numbers(tokens[-1])
    expected = {**before, "fixes": before["fixes"] + run.done["approval"]}
    if after != expected:
        run.wrong.append(f"numbers after are {after}, not {expected}")
    return {
        "people": people,
        "seconds": seconds,
        "resources": before["resources"],
        "before": before,
        "after": after,
        "done": run.done,
        "requests": sum(len(v) for v in run.times.values()),
        "wrong": run.wrong,
        "errors_5xx": run.errors_5xx,
        "times": {
            kind: {
                "requests": len(v),
                "middle": round(statistics.median(v), 3),
                "slowest": round(max(v), 3),
            }
            for kind, v in sorted(run.times.items())
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=str(__doc__).splitlines()[0])
    parser.add_argument("--api", required=True)
    parser.add_argument("--database", required=True, help="address of the owner of the database")
    parser.add_argument("--people", type=int, default=50)
    parser.add_argument("--seconds", type=float, default=600)
    parser.add_argument("--resources", type=int, default=5000)
    args = parser.parse_args()
    result = play(args.api, args.database, args.people, args.seconds, args.resources)
    print(json.dumps({**result, "wrong": result["wrong"][:20]}, indent=1))
    print(f"Wrong answers: {len(result['wrong'])}. Errors 5xx: {result['errors_5xx']}.")
    return 1 if result["wrong"] or result["errors_5xx"] else 0


if __name__ == "__main__":
    sys.exit(main())
