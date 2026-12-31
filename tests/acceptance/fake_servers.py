"""Small local servers that stand for Telegram, Slack, a webhook and a mail server."""

from __future__ import annotations

import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


class Web:
    """Keeps every request. With ``status`` other than 200 it refuses."""

    def __init__(self) -> None:
        self.got: list[tuple[str, dict[str, str], dict[str, Any]]] = []
        self.status = 200
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                body = self.rfile.read(int(self.headers["Content-Length"]))
                owner.got.append((self.path, dict(self.headers), json.loads(body)))
                self.send_response(owner.status)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *_args: Any) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class Mail:
    """A mail server that only keeps what it is given."""

    def __init__(self) -> None:
        self.got: list[str] = []
        self.socket = socket.create_server(("127.0.0.1", 0))
        self.port = self.socket.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                client, _ = self.socket.accept()
            except OSError:
                return
            with client, client.makefile("rwb") as wire:

                def say(text: str) -> None:
                    wire.write(text.encode() + b"\r\n")
                    wire.flush()

                say("220 local")
                while line := wire.readline():
                    command = line.decode(errors="replace").upper()
                    if command.startswith("DATA"):
                        say("354 go on")
                        text = []
                        while (part := wire.readline()) not in (b".\r\n", b""):
                            text.append(part.decode(errors="replace"))
                        self.got.append("".join(text))
                        say("250 kept")
                    elif command.startswith("QUIT"):
                        say("221 bye")
                        break
                    else:
                        say("250 ok")

    def close(self) -> None:
        self.socket.close()


class Bill:
    """Answers like Cost Explorer and counts the requests."""

    def __init__(self, amount: str) -> None:
        self.got: list[dict[str, Any]] = []
        owner = self
        total = {"UnblendedCost": {"Amount": amount, "Unit": "USD"}}
        answer = json.dumps({"ResultsByTime": [{"Total": total}]}).encode()

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                body = self.rfile.read(int(self.headers["Content-Length"]))
                owner.got.append(json.loads(body))
                self.send_response(200)
                self.send_header("Content-Type", "application/x-amz-json-1.1")
                self.send_header("Content-Length", str(len(answer)))
                self.end_headers()
                self.wfile.write(answer)

            def log_message(self, *_args: Any) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
