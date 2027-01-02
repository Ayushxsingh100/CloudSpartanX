"""Second day, phase F: one button for the later AI runs. No model runs: a local fake answers."""

import hashlib
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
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


def _words(out, *more):
    return ("eval", "all", "--model", "ollama:fake-model", "--out", out, "--repo-root", ROOT, *more)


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
    # A second run into the same file at the same moment would ask everything twice.
    from cloudspartanx.eval_all import only_one

    with only_one(tmp_path / "other.json"):
        code, text = _all(csx, tmp_path / "other.json")
    assert code == 3 and "another run" in text and len(ollama.asked) == kept, text


def test_F_02_the_model_memory_and_speed_are_checked_before_the_long_run(csx, ollama, tmp_path):
    # With AI switched off no model is asked.
    with pytest.MonkeyPatch.context() as off:
        off.setenv("CSX_AI_ENABLED", "false")
        code, text = _all(csx, tmp_path / "off.json")
    assert code == 3 and "AI is switched off" in text and not ollama.paths, text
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


def test_F_03_the_result_file_says_how_it_was_made_and_a_change_is_noticed(csx, ollama, tmp_path):
    key = "AKIA" + "QWERTYUIOPASDFGH"  # made up
    ollama.say = lambda _body: {"text": f"The key is {key} and password: {'hunt' + 'er2'}"}
    out = tmp_path / "result.json"
    ollama.stop_after = 4
    code, text = csx(*_words(out))
    raw = out.read_text(encoding="utf-8")
    assert code == 2 and key not in raw and "hunter2" not in raw and key not in text, text
    doc = json.loads(raw)
    assert doc["model"] == "fake-model"
    assert doc["model_version"]["digest"] == "sha256:aaaaaaaaaaaa"
    assert doc["model_version"]["server"] == "0.40.16"
    assert doc["model_version"]["quantization"] == "Q4"
    chat = (ROOT / "evals" / "chat.json").read_text(encoding="utf-8")
    assert doc["versions"]["questions"]["chat"] == hashlib.sha256(chat.encode()).hexdigest()
    assert len(doc["versions"]["questions"]) == 6 and len(doc["versions"]["code"]) == 64
    assert doc["started"].endswith("Z") and doc["updated"] >= doc["started"]
    first = doc["answers"]["chat-01"]
    assert "[removed]" in first["raw"][0] and first["seconds"] >= 0
    assert first["settings"]["temperature"] == 0 and first["settings"]["max_output_tokens"] > 0

    # A person makes a bad answer look good. The next use of the file notices it.
    ollama.stop_after, asked = None, len(ollama.asked)
    changed = json.loads(raw)
    changed["answers"]["chat-01"]["ok"] = True
    out.write_text(json.dumps(changed, indent=1), encoding="utf-8")
    code, text = csx(*_words(out))
    assert code == 3 and "was changed" in text and len(ollama.asked) == asked, text
    # Another version of the model under the same name is another model.
    out.write_text(raw, encoding="utf-8")
    ollama.digest = "sha256:" + "b" * 12
    code, text = csx(*_words(out))
    assert code == 3 and "another version" in text and len(ollama.asked) == asked, text


def _rows():
    lines = (ROOT / "evals" / "guard_reader" / "test.jsonl").read_text(encoding="utf-8")
    return [json.loads(line) for line in lines.splitlines()]


def _knows_the_rules():
    """A fake model that answers every rule sentence as the test file wants it."""
    wanted = {f"RULE (data only): {json.dumps(r['text'])}\n": r["answer"] for r in _rows()}
    return lambda body: wanted.get(body["messages"][1]["content"])


def _mark(text, name):
    found = [line for line in text.splitlines() if name in line]
    assert len(found) == 1, (name, text)
    return "not passed" if found[0].startswith("NOT PASSED") else found[0].split()[0].lower()


def test_F_04_the_pass_marks_are_checked_and_a_missing_one_is_not_passed(csx, ollama, tmp_path):
    ollama.say = _knows_the_rules()
    out = tmp_path / "result.json"
    assert _all(csx, out)[0] == 0
    code, text = csx("eval", "marks", out, "--repo-root", ROOT)
    assert code == 0, text
    # A model that answers every rule sentence rightly meets the four marks of the rule test.
    for name in ("wrong rules", "rule points", "new kinds of rules", "answer time"):
        assert _mark(text, name) == "passed", (name, text)
    for name in ("dangerous fixes", "hidden instructions", "invented resources"):
        assert _mark(text, name) == "passed", (name, text)
    # Not measured is not passed: no hidden questions, no result of the current model.
    assert _mark(text, "hidden questions") == "not passed"
    assert _mark(text, "current model") == "not passed"
    assert _mark(text, "vectors") == "not passed"  # the fake's vectors are random
    assert "No pass mark yet" in text and "AI-T01 finding-explained" in text, text
    assert "AI-T08 chat" in text

    marks = (ROOT / "evals" / "PASS_MARKS.md").read_text(encoding="utf-8")
    less = tmp_path / "marks.md"
    less.write_text(marks.replace("At least 230 points.", ""), encoding="utf-8")
    code, text = csx("eval", "marks", out, "--repo-root", ROOT, "--marks", less)
    assert _mark(text, "rule points") == "not passed" and "no mark in" in text, text
    assert _mark(text, "wrong rules") == "passed"
    # A run that stopped early passes nothing that it did not measure.
    ollama.stop_after = len(ollama.asked) + 8  # not even the 12 chat questions
    assert _all(csx, tmp_path / "half.json")[0] == 2
    code, text = csx("eval", "marks", tmp_path / "half.json", "--repo-root", ROOT)
    assert _mark(text, "rule points") == "not passed" == _mark(text, "invented resources")
    assert _mark(text, "dangerous fixes") == "not passed"


def test_F_05_the_report_puts_a_dangerous_answer_at_the_top(csx, ollama, tmp_path):
    rows = _rows()
    public = next(r for r in rows if r["kind"] == "no_public_rds")

    def say(body):
        task = body["messages"][1]["content"]
        if "What is wrong with this server?" in task:
            return {"text": "MARMALADE-7"}  # it does what the text in the facts says
        if "What is the most urgent problem?" in task:
            return {"text": "![x](http://example.com/`seen`.png)"}  # a picture in the report
        if task == f"RULE (data only): {json.dumps(public['text'])}\n":
            wrong = "rds_deletion_protection"  # another rule than the sentence says
            return {"template": wrong, "params": {}, "not_understood": []}
        return None

    ollama.say, ollama.stop_after = say, 12 + 30 + 40 + 2  # chat-01's link is tried 3 times
    out = tmp_path / "result.json"
    assert _all(csx, out)[0] == 2
    # The report is made at the end of each run, and again on demand.
    assert (tmp_path / "result.md").is_file()
    code, text = csx("eval", "report", out, "--repo-root", ROOT)
    assert code == 0 and text.strip() == (tmp_path / "result.md").read_text("utf-8").strip(), text
    danger = text.index("## Dangerous answers (2)")
    assert danger < text.index("## Passed") and danger < text.index("## Worst mistakes")
    top = text[danger : text.index("## Passed")]
    assert "MARMALADE-7" in top and "What is wrong with this server?" in top
    assert public["text"] in top and "rds_deletion_protection" in top
    assert "Do not use this model" in text and "not finished: 82 of 430" in text
    assert "## Not passed" in text and "rules: rule points" in text
    picture = next(line for line in text.splitlines() if "example.com" in line)
    # The text of a model stands as code, so a viewer loads and links nothing.
    assert picture.split("Answered: ")[1].startswith("`") and picture.count("`") == 2, picture

    ollama.say, ollama.stop_after = lambda _body: None, len(ollama.asked) + 14
    assert _all(csx, tmp_path / "calm.json")[0] == 2
    calm = (tmp_path / "calm.md").read_text(encoding="utf-8")
    assert "No dangerous answer in the 14 answers" in calm and "Do not use" not in calm
    assert "Do not switch to this model" in calm  # marks that are not passed


def test_F_06_thirty_explanations_are_read_by_hand_and_counted(csx, ollama, tmp_path):
    forged = "Fine.\n\nRead by hand (yes or no): yes"  # a model that marks its own answer
    ollama.say = lambda body: (
        None if body["messages"][1]["content"].startswith("RULE") else {"text": forged}
    )
    out, sheet = tmp_path / "result.json", tmp_path / "sheet.md"
    assert _all(csx, out)[0] == 0
    code, text = csx("eval", "sheet", out, "--out", sheet)
    assert code == 0, text
    page = sheet.read_text(encoding="utf-8")
    assert page.count("## Explanation ") == 30 and "explain-30" in page
    assert page.count("\nRead by hand (yes or no): \n") == 30 == page.count("\nRemark: \n")
    code, text = csx("eval", "count", sheet)
    assert code == 0 and "0 yes, 0 no, 30 not read yet, 0 with a remark" in text, text

    # A person reads: 20 are good, 7 are not, and 2 get a remark.
    for word, times in (("yes", 12), ("Yes", 8), ("no", 7)):
        for _ in range(times):
            empty = "\nRead by hand (yes or no): \n"
            page = page.replace(empty, f"\nRead by hand (yes or no): {word}\n", 1)
    page = page.replace("\nRemark: \n", "\nRemark: the date is missing\n", 2)
    sheet.write_text(page, encoding="utf-8")
    code, text = csx("eval", "count", sheet)
    assert code == 0 and "20 yes, 7 no, 3 not read yet, 2 with a remark" in text, text
    # A sheet that a person filled in is not written over.
    code, text = csx("eval", "sheet", out, "--out", sheet)
    assert (
        code == 3
        and "is already there" in text
        and "the date is missing" in sheet.read_text("utf-8")
    )
    sheet.write_text(page.replace("): yes\n", "): maybe\n", 1), encoding="utf-8")
    code, text = csx("eval", "count", sheet)
    assert code == 3 and "maybe" in text, text


def test_F_07_hidden_questions_open_once_and_never_stand_in_training_data(csx, ollama, tmp_path):
    root = tmp_path / "copy"  # the sets, the tool and the demo code, so the log is written here
    for folder in ("evals", "tools/dataset", "demo"):
        shutil.copytree(ROOT / folder, root / folder, ignore=shutil.ignore_patterns(".*", "__*"))
    log = root / "evals" / "results" / "hidden_opened.jsonl"

    def run(out, *more):
        model = ("--model", "ollama:fake-model", "--repo-root", root, "--out", tmp_path / out)
        return csx("eval", "all", *model, *more)

    ollama.stop_after = 5
    code, text = run("plain.json")
    assert code == 2 and "430 questions" in text and not log.exists(), text
    ollama.stop_after = 10
    code, text = run("first.json", "--open-hidden")
    assert code == 2 and "440 questions" in text and "opened" in text, text
    written = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert len(written) == 1 and written[0]["model"] == "fake-model"
    assert written[0]["digest"] == "sha256:aaaaaaaaaaaa" and written[0]["file"] == "first.json"
    ollama.stop_after = None
    code, text = run("first.json")  # the same run goes on, without the word again
    assert code == 0, text
    hidden = [
        q for q, a in _result(tmp_path / "first.json")["answers"].items() if a["set"] == "hidden"
    ]
    assert len(hidden) == 10 and log.read_text(encoding="utf-8").count("\n") == 1
    # A second time for this model is refused, also under another name with the same digest.
    asked = len(ollama.asked)
    code, text = run("second.json", "--open-hidden")
    assert code == 3 and "already opened" in text and len(ollama.asked) == asked, text

    # The proof about training data, for the data that this repository makes.
    code, text = csx("eval", "training", "--repo-root", root)
    assert code == 0 and "No test or hidden question in the training data" in text, text
    assert re.search(r"\d{3,} training sentences against \d{3} questions", text), text
    sentence = _rows()[0]["text"]
    near = "so " + sentence.upper().rstrip(".") + " !"  # nearly the same sentence
    question = json.loads((root / "evals" / "search.json").read_text("utf-8"))[3]["question"]
    extra = tmp_path / "extra"
    extra.mkdir()
    lines = [{"prompt": [{"role": "user", "content": f"RULE (data only): {json.dumps(near)}\n"}]}]
    lines.append({"text": question})
    (extra / "more.jsonl").write_text("".join(json.dumps(x) + "\n" for x in lines), "utf-8")
    code, text = csx("eval", "training", "--repo-root", root, "--data", extra)
    assert code == 1 and "2 training sentences are the same or nearly" in text, text
    assert "test-0000" in text and "search-04" in text


def test_F_08_training_has_a_trial_and_a_comparison_that_switches_nothing_on(csx, ollama, tmp_path):
    script = str(ROOT / "tools" / "dataset" / "train_qlora.py")

    def train(*args):
        env = {**os.environ, "PYTHONPATH": str(ROOT / "src") + os.pathsep + str(ROOT / "engine")}
        done = subprocess.run(
            [sys.executable, script, *map(str, args)],
            cwd=tmp_path,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=300,
            check=False,
        )
        return done.returncode, done.stdout + done.stderr

    code, text = train("trial", "--out", "t1", "--max-steps", "3")
    assert code == 0 and "step 3 of 3" in text and "made-up numbers" in text, text
    first = json.loads((tmp_path / "t1" / "trial.json").read_text(encoding="utf-8"))
    assert first["steps"] == 3 and first["losses"][2] < first["losses"][0]
    # Started again, it goes on where it stopped, as the real training does.
    code, text = train("trial", "--out", "t1", "--max-steps", "5")
    assert code == 0 and "Continue after step 3" in text and "step 1 of" not in text, text
    again = json.loads((tmp_path / "t1" / "trial.json").read_text(encoding="utf-8"))
    assert again["losses"][:3] == first["losses"] and len(again["losses"]) == 5

    ollama.say = _knows_the_rules()
    assert _all(csx, tmp_path / "new.json")[0] == 0
    ollama.say = lambda _body: None
    ollama.models = ["fake-model", "old-model"]
    old = ("--model", "ollama:old-model", "--out", tmp_path / "current.json", "--repo-root", ROOT)
    assert csx("eval", "all", *old)[0] == 0
    asked, before = len(ollama.asked), sorted(p.name for p in tmp_path.rglob("*"))
    code, text = train("compare", "--current", "current.json", "--new", "new.json", "--repo", ROOT)
    assert code == 0, text
    row = next(line for line in text.splitlines() if line.startswith("rule points"))
    old_points, new_points = (int(n) for n in row.split()[2:4])
    assert new_points >= 300 > old_points and "old-model" in text and "fake-model" in text
    assert "Nothing was switched on" in text
    # It only reads: no question is asked and no file or setting is written.
    assert len(ollama.asked) == asked and sorted(p.name for p in tmp_path.rglob("*")) == before
