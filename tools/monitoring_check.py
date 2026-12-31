"""Ask the monitoring profile of the Compose file: are all programs read, all dashboards loaded?

Used by the GitHub job ``containers``. It needs ``CSX_GRAFANA_PASSWORD``.
"""

from __future__ import annotations

import base64
import json
import os
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any

PROGRAMS = {"api:9100", "worker:9100", "sender:9100", "ai-worker:9100"}
BOARDS = Path(__file__).resolve().parents[1] / "ops" / "grafana" / "dashboards"


def read(url: str, password: str = "") -> Any:
    request = urllib.request.Request(url)
    if password:
        word = base64.b64encode(f"admin:{password}".encode()).decode("ascii")
        request.add_header("Authorization", f"Basic {word}")
    with urllib.request.urlopen(request, timeout=10) as answer:  # noqa: S310
        return json.load(answer)


def main() -> int:
    password = os.environ["CSX_GRAFANA_PASSWORD"]
    wanted = {json.loads(p.read_text(encoding="utf-8"))["uid"] for p in BOARDS.glob("*.json")}
    last = "nothing was read"
    for _ in range(40):
        try:
            targets = read("http://127.0.0.1:9090/api/v1/targets")["data"]["activeTargets"]
            up = {t["labels"]["instance"] for t in targets if t["health"] == "up"}
            found = {d["uid"] for d in read("http://127.0.0.1:3001/api/search", password)}
            if up == PROGRAMS and wanted <= found:
                print(f"Prometheus reads {sorted(up)}; Grafana loaded {sorted(wanted)}")
                return 0
            last = f"read: {sorted(up)}; dashboards: {sorted(found)}"
        except OSError as exc:
            last = type(exc).__name__
        time.sleep(3)
    print(f"Monitoring is not complete: {last}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
