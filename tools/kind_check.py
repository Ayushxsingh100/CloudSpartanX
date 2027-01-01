"""Send checks to the product in kind, end one API program hard, and count lost requests.

The GitHub job "kind" runs it after ``kubectl apply -k``. It needs ``CSX_API_URL`` and
``CSX_API_TOKEN``. With ``--compare`` it only compares ``cloudspartanx stages`` with
``kubectl kustomize``. It prints no token.

The stream does what any client of a service with several copies does: a request that only reads,
and got no answer, is asked again. It counts how often that was needed, and how many requests got
no answer at all.
"""

from __future__ import annotations

import argparse
import http.client
import itertools
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from cloudspartanx.api_client import ApiClient
from cloudspartanx.code_bundle import read_code
from cloudspartanx.stages import render

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "engine" / "fixtures" / "canonical_regression"
KUBE = ROOT / "deploy" / "kubernetes" / "overlays"


def send_checks(url: str, token: str, project: str) -> dict[str, str]:
    """A safe and a dangerous change, checked by the server."""
    client = ApiClient(project, url=url, token=token)
    old = read_code(FIXTURES / "baseline")
    out = {}
    for name, folder in (("safe", "patch_safe"), ("dangerous", "patch_regression")):
        job = client.server_check(old, read_code(FIXTURES / folder))
        out[name] = str((job.get("result") or {}).get("outcome", ""))
    return out


def stream(
    addresses: Sequence[str],
    token: str,
    path: str,
    count: int,
    pause: float,
    *,
    at_half: Callable[[], None] | None = None,
    tries: int = 40,
) -> dict[str, int]:
    """``count`` requests, one after the other. Returns asked, answered, lost and again."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    turn = itertools.cycle(addresses)
    told = {"asked": 0, "answered": 0, "lost": 0, "again": 0}
    for number in range(count):
        if at_half and number == count // 2:
            at_half()
        told["asked"] += 1
        for attempt in range(tries):
            request = urllib.request.Request(
                next(turn) + path, headers={"Authorization": f"Bearer {token}"}
            )
            try:
                with opener.open(request, timeout=10) as answer:
                    json.load(answer)
                told["answered"] += 1
                break
            except urllib.error.HTTPError as exc:
                if exc.code < 500:  # a refusal is an answer, and asking again changes nothing
                    told["answered"] += 1
                    break
            except (OSError, ValueError, http.client.HTTPException):
                pass
            if attempt + 1 < tries:
                told["again"] += 1
                time.sleep(0.25)
        else:
            told["lost"] += 1
        time.sleep(pause)
    return told


def _kubectl(*words: str) -> str:
    done = subprocess.run(["kubectl", *words], check=True, capture_output=True, text=True)
    return done.stdout


def compare() -> int:
    """Our reading of the files is the same as the one of Kubernetes."""
    import yaml

    for stage in ("test", "production"):
        theirs = {
            (o["kind"], o["metadata"]["name"]): o
            for o in yaml.safe_load_all(_kubectl("kustomize", str(KUBE / stage)))
        }
        ours = render(KUBE / stage)
        different = sorted(k for k in set(ours) | set(theirs) if ours.get(k) != theirs.get(k))
        if different:
            print(f"{stage}: cloudspartanx stages and kubectl do not agree about {different}")
            return 1
        print(f"{stage}: {len(ours)} objects, the same as kubectl kustomize")
    return 0


def _restarts() -> int:
    pods = json.loads(
        _kubectl("get", "pods", "-n", "cloudspartanx", "-l", "app=cloudspartanx-api", "-o", "json")
    )
    return sum(s["restartCount"] for p in pods["items"] for s in p["status"]["containerStatuses"])


def _end_one_api_hard() -> None:
    # From the node, like a crash: the program gets no chance to finish anything.
    subprocess.run(
        ["docker", "exec", "kind-control-plane", "pkill", "-9", "-o", "-f",
         "cloudspartanx_api.app:app"],
        check=True,
    )  # fmt: skip


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--compare", action="store_true")
    if parser.parse_args(argv).compare:
        return compare()
    url, token = os.environ["CSX_API_URL"], os.environ["CSX_API_TOKEN"]
    request = urllib.request.Request(
        f"{url}/v1/projects",
        data=json.dumps({"name": "kind"}).encode("utf-8"),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=30) as answer:
        project: Any = json.load(answer)["id"]
    checks = send_checks(url, token, project)
    print(f"checks: {checks}")
    before = _restarts()
    told = stream([url], token, f"/v1/projects/{project}", 60, 0.5, at_half=_end_one_api_hard)
    ended = 0
    for _ in range(60):
        ended = _restarts() - before
        if ended:
            break
        time.sleep(1)
    print(f"stream: {told}, API programs that ended: {ended}")
    good = checks == {"safe": "PASS", "dangerous": "BLOCK"} and told["lost"] == 0 and ended >= 1
    print("OK" if good else "NOT OK")
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
