"""A real PostgreSQL for the tests, without Docker. The data is in .venv and is only for tests.

python tools/local_db.py start [name]   starts it and prints its address
python tools/local_db.py stop           stops all servers of this folder
"""

import os
import shutil
import socket
import subprocess
import sys
from importlib.util import find_spec
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / ".venv" / "local_db"


def _bin() -> Path:
    spec = find_spec("pixeltable_pgserver")
    if spec is None or not spec.submodule_search_locations:
        raise SystemExit("Install it first: python -m pip install pixeltable-pgserver==0.7.2")
    return Path(next(iter(spec.submodule_search_locations))) / "pginstall" / "bin"


def _run(program: str, *args: str, check: bool = True) -> int:
    tool = shutil.which(program, path=str(_bin()))
    if tool is None:
        raise SystemExit(f"{program} is not in {_bin()}")
    # No pipes here: on Windows the server would keep them open, and this would wait for ever.
    done = subprocess.run(
        [tool, *args],
        check=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if check and done.returncode:
        raise SystemExit(f"{program} ended with {done.returncode}. Read {DATA}/*.log")
    return done.returncode


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _without_pgcrypto() -> None:
    """This small PostgreSQL has no pgcrypto. The migrations name it but use nothing of it."""
    for share in _bin().parent.glob("share/**/extension"):
        control = share / "pgcrypto.control"
        if not control.is_file():
            (share / "pgcrypto--1.3.sql").write_text("-- empty\n", encoding="utf-8")
            control.write_text("default_version = '1.3'\nrelocatable = true\n", encoding="utf-8")


def start(name: str = "main") -> str:
    """Start the server of this name if it does not run. Returns the address of its database."""
    _without_pgcrypto()
    folder, port_file = DATA / name, DATA / f"{name}.port"
    DATA.mkdir(parents=True, exist_ok=True)
    if not (folder / "PG_VERSION").is_file():
        shutil.rmtree(folder, ignore_errors=True)
        _run("initdb", "-D", str(folder), "-U", "postgres", "--auth=trust", "--encoding=UTF8")
    if _run("pg_ctl", "-D", str(folder), "status", check=False):
        port = _free_port()
        options = f"-p {port} -c listen_addresses=127.0.0.1 -c fsync=off -c max_connections=200"
        if os.name != "nt":
            options += " -c unix_socket_directories="
        log = str(DATA / f"{name}.log")
        _run("pg_ctl", "-D", str(folder), "-l", log, "-o", options, "-w", "start")
        port_file.write_text(str(port), encoding="utf-8")
    port = int(port_file.read_text(encoding="utf-8"))
    import psycopg

    with psycopg.connect(
        f"postgresql://postgres@127.0.0.1:{port}/postgres", autocommit=True
    ) as conn:
        if not conn.execute("SELECT 1 FROM pg_database WHERE datname = 'csx_day_test'").fetchone():
            conn.execute("CREATE DATABASE csx_day_test")
    return f"postgresql://postgres:local@127.0.0.1:{port}/csx_day_test"


def stop() -> None:
    for folder in sorted(p for p in DATA.glob("*") if (p / "PG_VERSION").is_file()):
        _run("pg_ctl", "-D", str(folder), "-m", "fast", "-w", "stop", check=False)


if __name__ == "__main__":
    if sys.argv[1:2] == ["stop"]:
        stop()
    else:
        print(start(*sys.argv[2:3]))
