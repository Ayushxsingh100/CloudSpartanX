"""Second day, phase F: one button for the later AI runs. No model runs: a local fake answers."""

import hashlib
import http.server
import json
import re
import threading
import time
from collections import Counter
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
# 12 chat + 30 explanations + 306 rule sentences + 40 searches + 13 x 2 fixes + 8 x 2 retries
QUESTIONS = 430


class _Ollama:
    """A local server that speaks the HTTP of Ollama, for questions and for vectors."""

    def __init__(self):
        self.asked = []  # the question of every chat request that got an answer
        self.paths = []
        self.stop_after = None  # then the server fails, like a model that was stopped
        self.digest = "sha256:" + "a" * 12
        self.models = ["fake-model"]
        self.size = 2_000_000_000
        self.wait = 0.0  # seconds before an answer
        self.say = lambda _body: None
        fake = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _send(self, status, value):
                raw = json.dumps(value).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                fake.paths.append(self.path)
                if self.path == "/api/version":
                    return self._send(200, {"version": "0.40.16"})
                tags = [
                    {
                        "name": n,
                        "digest": fake.digest,
                        "size": fake.size,
                        "details": {"quantization_level": "Q4"},
                    }
                    for n in fake.models
                ]
                return self._send(200, {"models": tags})

            def do_POST(self):
                fake.paths.append(self.path)
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.path == "/api/embed":
                    vectors = [
                        [b / 255 for b in hashlib.sha256(t.encode()).digest()[:8]]
                        for t in body["input"]
                    ]
                    return self._send(200, {"embeddings": vectors})
                if fake.stop_after is not None and len(fake.asked) >= fake.stop_after:
                    return self._send(503, {"error": "the model was stopped"})
                task = body["messages"][1]["content"]
                fake.asked.append(task)
                time.sleep(fake.wait)
                content = fake.say(body)
                if content is None:
                    rule = task.startswith("RULE (data only)")
                    content = (
                        {"template": "none", "params": {}, "not_understood": ["all of it"]}
                        if rule
                        else {"text": "Look at this first."}
                    )
                reply = {"message": {"content": json.dumps(content)}, "done": True}
                return self._send(200, reply)

            def log_message(self, *_args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"


@pytest.fixture
def ollama(monkeypatch):
    fake = _Ollama()
    for name in ("CSX_AI_ENABLED", "CSX_AI_CHECK_MODEL", "CSX_AI_SETTINGS", "CSX_AI_TIMEOUT"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CSX_AI_URL", fake.url)
    yield fake
    fake.server.shutdown()


def _all(csx, out, *more):
    return csx(
        "eval", "all", "--model", "ollama:fake-model", "--out", out, "--repo-root", ROOT, *more
    )


def _result(out):
    return json.loads(Path(out).read_text(encoding="utf-8"))


def test_F_01_eval_all_counts_stops_and_goes_on_without_asking_twice(csx, ollama, tmp_path):
    out = tmp_path / "result.json"
    ollama.stop_after = 100  # 12 chat, 30 explanations, then 58 rule sentences
    code, text = _all(csx, out)
    assert code == 2 and f"{QUESTIONS} questions" in text, text
    assert text.index(f"{QUESTIONS} questions") < text.index("chat-01")  # said before the start
    assert "Not complete" in text and len(_result(out)["answers"]) == 100

    ollama.stop_after = None
    code, text = _all(csx, out)
    assert code == 0, text
    answers = _result(out)["answers"]
    assert len(answers) == QUESTIONS
    sets = [q["set"] for q in answers.values()]
    assert list(dict.fromkeys(sets)) == ["chat", "explain", "rules", "search", "fixer", "retry"]
    assert [sets.count(name) for name in dict.fromkeys(sets)] == [12, 30, 306, 40, 26, 16]
    # Every answer that the model gave is kept, so no request was made a second time.
    kept = sum(len(q["raw"]) for q in answers.values() if q["set"] != "search")
    assert kept == len(ollama.asked)
    rules = Counter(task for task in ollama.asked if task.startswith("RULE (data only)"))
    assert len(rules) == 306 and set(rules.values()) == {1}


def test_F_02_the_model_memory_and_speed_are_checked_before_the_long_run(csx, ollama, tmp_path):
    ollama.models = ["another-model"]
    code, text = _all(csx, tmp_path / "none.json")
    assert code == 3 and "not installed" in text and not ollama.asked, text

    ollama.models, ollama.wait, ollama.stop_after = ["fake-model"], 0.2, 5
    ollama.size = 900_000_000_000  # larger than the memory of this computer
    code, text = _all(csx, tmp_path / "result.json")
    for said in ("fake-model", "sha256:aaaaaaaaaaaa", "Q4", "Ollama 0.40.16", "Free memory: "):
        assert said in text, (said, text)
    assert re.search(r"Free memory: \d+\.\d GB", text) and "larger than the free memory" in text
    # Three questions are timed. At 0.2 s each, the other 427 take a minute and a half or more.
    told = re.search(r"About (\d+) (seconds|minutes) for the other 427 questions", text)
    assert told, text
    seconds = int(told[1]) * (60 if told[2] == "minutes" else 1)
    assert 80 <= seconds <= 240
    assert text.index("chat-03") < told.start() < text.index("chat-04")
    # Nothing is downloaded: only these four addresses of the local server are used.
    assert set(ollama.paths) <= {"/api/version", "/api/tags", "/api/chat", "/api/embed"}
