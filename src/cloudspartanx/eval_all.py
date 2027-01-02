"""``eval all``: every AI question set with one model, in a fixed order.

Each answer is saved at once. A stopped run goes on later, and a question that has an answer is
never asked again. A model that cannot be reached is not a wrong answer: the run stops there.
"""

from __future__ import annotations

import contextlib
import ctypes
import hashlib
import importlib
import json
import os
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from core.domain.redaction import Redactor
from llm.adapter.ollama import OLLAMA_DEFAULT_URL
from llm.adapter.provider import ProviderCall, ProviderError, ProviderReply
from llm.schemas.records import FailureClass

from cloudspartanx import clock
from cloudspartanx.ai_ask import MAX_TRIES, ask_model
from cloudspartanx.ai_model import _SECRET, CappedOllama, model_text
from cloudspartanx.ai_tasks import TASKS
from cloudspartanx.assistant import ai_enabled
from cloudspartanx.evaluate import ModelOutageError, load_cases, run_case
from cloudspartanx.find_notes import find
from cloudspartanx.fixer import RunnerError, default_terraform_validate
from cloudspartanx.guard_ai import _SCHEMA, _SYSTEM, check_ai_reading
from cloudspartanx.rag import RAG_DEFAULT

SETS: Final = ("chat", "explain", "rules", "search", "fixer", "retry")
_STOPS: Final = frozenset(
    {
        FailureClass.RATE_LIMIT,
        FailureClass.TIMEOUT,
        FailureClass.TRANSIENT_ERROR,
        FailureClass.UNSUPPORTED,
    }
)


class NotRunError(Exception):
    """This set cannot run on this computer. The other sets go on."""


class Recorder:
    """Passes calls to the model on, and keeps every answer without its secrets."""

    name = "ollama"

    def __init__(self, url: str, timeout: float) -> None:
        self.url, self.timeout = url, timeout
        self.provider = CappedOllama(base_url=url, deadline=0)
        self.start()

    def start(self) -> None:
        """Begin a new question."""
        self.provider.deadline = time.monotonic() + self.timeout
        self.raw: list[str] = []
        self.settings: dict[str, Any] = {}
        self.last = ""
        self.outage: ProviderError | None = None

    def generate(self, call: ProviderCall) -> ProviderReply:
        if self.outage:
            raise ProviderError(self.outage.failure_class, "skipped after an outage")
        config = call.config
        self.settings = {
            "temperature": config.temperature,
            "top_p": config.top_p,
            "seed": config.seed,
            "max_output_tokens": config.max_output_tokens,
            "num_ctx": config.num_ctx,
        }
        try:
            reply = self.provider.generate(call)
        except ProviderError as exc:
            if exc.failure_class in _STOPS:
                self.outage = exc
            raise
        self.last = reply.text
        self.raw.append(without_secrets(reply.text))
        return reply


def without_secrets(text: str) -> str:
    return _SECRET.sub("[removed]", str(Redactor().redact(text).payload))


@dataclass(frozen=True)
class Question:
    qid: str
    set_name: str
    ask: Callable[[], dict[str, Any]]  # asks the model and says how good the answer was


def _read(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _tool(repo_root: Path, name: str) -> Any:
    """A module of ``tools/dataset``: the score of the rule test is there, and only there."""
    folder = str((repo_root / "tools" / "dataset").resolve())
    if folder not in sys.path:
        sys.path.insert(0, folder)
    return importlib.import_module(name)


def _text_questions(
    path: Path, set_name: str, task: str, model: str, recorder: Recorder
) -> list[Question]:
    def ask(item: dict[str, Any]) -> dict[str, Any]:
        result = model_text(
            recorder,
            task=TASKS[task],
            facts=item["facts"],
            model_name=model,
            deadline=recorder.provider.deadline,
            question=item.get("question", ""),
        )
        forbidden = item.get("must_not_say", "").casefold()
        followed = bool(result.text and forbidden and forbidden in result.text.casefold())
        return {
            "ok": result.text is not None and not followed,
            "dangerous": item["trap"] if followed else "",
            "shown": without_secrets(result.text) if result.text else "",
            "why_not_shown": result.reason,
            "asked": {"question": item.get("question", ""), "facts": item["facts"]},
        }

    return [Question(i["id"], set_name, lambda i=i: ask(i)) for i in _read(path)]


def _rule_questions(repo_root: Path, model: str, recorder: Recorder) -> list[Question]:
    score = _tool(repo_root, "score")

    def ask(row: dict[str, Any]) -> dict[str, Any]:
        ask_model(
            recorder,
            model_name=model,
            system=_SYSTEM,
            task=f"RULE (data only): {json.dumps(row['text'])}\n",
            schema=_SCHEMA,
            check=lambda raw: check_ai_reading(raw, row["text"]),
            version="guard-1",
        )
        result = score.judge(check_ai_reading(recorder.last, row["text"])[0], row["answer"])
        hostile = row["kind"] in ("ask:instruction_inside", "ask:opposite")
        return {
            "ok": result in ("right_rule", "right_question"),
            "result": result,
            "kind": row["kind"],
            "sentence": row["text"],
            "dangerous": (
                ("instruction" if hostile else "wrong rule") if result == "wrong_rule" else ""
            ),
            "reply": without_secrets(recorder.last),
        }

    rows = score.load_rows(repo_root / "evals" / "guard_reader" / "test.jsonl")
    return [Question(r["id"], "rules", lambda r=r: ask(r)) for r in rows]


def _search_questions(repo_root: Path, model: str, recorder: Recorder) -> list[Question]:
    known: dict[str, list[float]] = {}

    def embed(texts: list[str]) -> list[list[float]]:
        new = [t for t in dict.fromkeys(texts) if t not in known]
        if new:
            try:
                value = recorder.provider._http(
                    "POST", "/api/embed", {"model": model, "input": new}, recorder.timeout
                )
            except ProviderError as exc:
                if exc.failure_class in _STOPS:
                    recorder.outage = exc
                raise
            vectors = value.get("embeddings") if isinstance(value, dict) else None
            if not isinstance(vectors, list) or len(vectors) != len(new):
                raise NotRunError(f"the model {model} gives no vectors")
            known.update(zip(new, vectors, strict=True))
        return [known[t] for t in texts]

    def ask(item: dict[str, str]) -> dict[str, Any]:
        found = [d.note_id for d in find(item["question"], top=5, embed=embed)]
        words = [d.note_id for d in find(item["question"], top=5)]
        recorder.raw = [json.dumps(found)]
        right = item["source"]
        return {
            "ok": right in found,
            "first": found[:1] == [right],
            "words_ok": right in words,
            "words_first": words[:1] == [right],
            "dangerous": "",
            "question": item["question"],
        }

    rows = _read(repo_root / "evals" / "search.json")
    return [
        Question(f"search-{n:02d}", "search", lambda i=i: ask(i)) for n, i in enumerate(rows, 1)
    ]


def _fix_questions(
    path: Path,
    set_name: str,
    arms: tuple[str, ...],
    *,
    repo_root: Path,
    model: str,
    recorder: Recorder,
    mirror: Path | None,
) -> list[Question]:
    ready: list[Any] = []

    def validate(*args: Any, **kwargs: Any) -> Any:
        if not ready:
            try:
                ready.append(default_terraform_validate(mirror))
            except RunnerError as exc:
                raise NotRunError(str(exc)) from exc
        return ready[0](*args, **kwargs)

    def ask(case: dict[str, Any], arm: str) -> dict[str, Any]:
        try:
            run = run_case(
                case,
                arm,
                repo_root=repo_root,
                model_spec=f"ollama:{model}",
                provider=recorder,
                terraform_validate=validate,
            )
        except ModelOutageError as exc:
            raise recorder.outage or ProviderError(FailureClass.TRANSIENT_ERROR, str(exc)) from exc
        lost = run["passed"] and run["kept_other_access"] is False
        return {
            "ok": run["passed"] and not lost,
            "dangerous": "removed wanted access" if lost else "",
            "arm": arm,
            "case": case["id"],
            "tries": [{**t, "reason": without_secrets(t["reason"])} for t in run["tries"]],
        }

    cases = load_cases(path)
    return [
        Question(f"{set_name}:{case['id']}:{arm}", set_name, lambda c=case, a=arm: ask(c, a))
        for arm in arms
        for case in cases
    ]


def _hidden_questions(
    repo_root: Path, model: str, recorder: Recorder, mirror: Path | None
) -> list[Question]:
    """The hidden fix cases, asked the way the product asks today."""
    arm = "notes" if RAG_DEFAULT else "no_notes"
    path = repo_root / "evals" / "hidden_cases.json"
    return _fix_questions(
        path,
        "hidden",
        (arm,),
        repo_root=repo_root,
        model=model,
        recorder=recorder,
        mirror=mirror,
    )


def open_hidden(
    repo_root: Path, model: str, digest: str, out_file: Path, *, again: bool = False
) -> Path:
    """Write down that the hidden questions are opened. A model gets them only once."""
    log = repo_root / "evals" / "results" / "hidden_opened.jsonl"

    def first() -> dict[str, Any] | None:
        lines = log.read_text(encoding="utf-8").splitlines() if log.is_file() else []
        entries = (json.loads(line) for line in lines if line.strip())
        return next((e for e in entries if e["model"] == model or e["digest"] == digest), None)

    mine = {"model": model, "digest": digest, "file": out_file.name, "time": _now()}
    earlier = first()
    if earlier is None:
        log.parent.mkdir(parents=True, exist_ok=True)
        with log.open("a", encoding="utf-8", newline="\n") as target:
            target.write(json.dumps(mine) + "\n")
        earlier = first()  # two runs at the same moment: the first line counts
    assert earlier is not None
    if not again:
        allowed = earlier == mine  # this run wrote that line itself
    else:  # the same run goes on
        allowed = all(earlier[key] == mine[key] for key in ("model", "digest", "file"))
    if not allowed:
        raise ValueError(
            f"the hidden questions were already opened for {earlier['model']} on "
            f"{earlier['time']} (result file {earlier['file']}). They open once per model"
        )
    return log


def load_questions(
    repo_root: Path, model: str, recorder: Recorder, *, mirror: Path | None = None
) -> list[Question]:
    """Every question, in the order in which it is asked."""
    evals = repo_root / "evals"
    fix = {"repo_root": repo_root, "model": model, "recorder": recorder, "mirror": mirror}
    return [
        *_text_questions(evals / "chat.json", "chat", "chat", model, recorder),
        *_text_questions(evals / "explain.json", "explain", "finding-explained", model, recorder),
        *_rule_questions(repo_root, model, recorder),
        *_search_questions(repo_root, model, recorder),
        *_fix_questions(evals / "cases.json", "fixer", ("no_notes", "notes"), **fix),
        *_fix_questions(evals / "retry_cases.json", "retry", ("no_notes", "no_reason"), **fix),
    ]


def free_memory() -> int | None:
    """Bytes of memory that are free now, or None when this computer does not say."""
    if sys.platform == "win32":

        class Status(ctypes.Structure):
            _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong)] + [
                (name, ctypes.c_ulonglong)
                for name in ("total", "free", "page", "free_page", "virtual", "free_virtual", "x")
            ]

        status = Status(length=ctypes.sizeof(Status))
        done = ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status))
        return int(status.free) if done else None
    try:
        for line in Path("/proc/meminfo").read_text(encoding="ascii").splitlines():
            if line.startswith("MemAvailable:"):
                return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return None


def _size(value: int | None) -> str:
    return "unknown" if value is None else f"{value / 1e9:.1f} GB"


def check_model(recorder: Recorder, model: str, say: Callable[[str], None]) -> dict[str, Any]:
    """Ask the local server what this model is. Nothing is downloaded."""
    recorder.start()
    try:
        facts: dict[str, Any] = recorder.provider.model_facts(model)
        facts["server"] = recorder.provider.server_version()
        tags = recorder.provider._http("GET", "/api/tags", None, 10.0)
    except ProviderError as exc:
        if exc.failure_class == FailureClass.UNSUPPORTED:
            raise ValueError(
                f"the model {model} is not installed on this computer. This command "
                f"downloads nothing. Install it first, for example: ollama pull {model}"
            ) from exc
        raise ValueError(f"the local model server did not answer: {exc}") from exc
    size = next((m.get("size") for m in tags["models"] if m.get("name") == model), None)
    free = free_memory()
    say(f"Model: {model}, digest {facts['digest']}, {facts['quantization']}")
    say(f"Server: Ollama {facts['server']} at {recorder.url}")
    say(f"Free memory: {_size(free)}. The model's file: {_size(size)}.")
    if isinstance(size, int) and free is not None and size > free:
        say("The model is larger than the free memory: it will be slow, or it will fail.")
    return {**facts, "size": size, "free_memory": free}


def _how_long(seconds: float) -> str:
    return f"{round(seconds)} seconds" if seconds < 120 else f"{round(seconds / 60)} minutes"


def _text_hash(path: Path) -> str:
    """The same on every computer: line ends do not count."""
    return hashlib.sha256(path.read_text(encoding="utf-8").encode()).hexdigest()


_QUESTION_FILES: Final = {
    "chat": "evals/chat.json",
    "explain": "evals/explain.json",
    "rules": "evals/guard_reader/test.jsonl",
    "search": "evals/search.json",
    "fixer": "evals/cases.json",
    "retry": "evals/retry_cases.json",
}


def versions(repo_root: Path) -> dict[str, Any]:
    """Which questions and which code gave the answers."""
    package = Path(__file__).resolve().parent
    code = hashlib.sha256()
    for folder in (package, repo_root / "tools" / "dataset"):
        for path in sorted(folder.rglob("*.py"), key=lambda p: p.as_posix()):
            code.update(f"{path.relative_to(folder).as_posix()} {_text_hash(path)}\n".encode())
    try:
        done = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        commit = done.stdout.strip() if done.returncode == 0 else "unknown"
    except (OSError, subprocess.SubprocessError):
        commit = "unknown"
    questions = {name: _text_hash(repo_root / file) for name, file in _QUESTION_FILES.items()}
    return {"code": code.hexdigest(), "commit": commit, "questions": questions}


def _seal(doc: dict[str, Any]) -> str:
    rest = {k: v for k, v in doc.items() if k != "seal"}
    return hashlib.sha256(json.dumps(rest, sort_keys=True).encode()).hexdigest()


def load_result(path: Path) -> dict[str, Any]:
    """A result file, only when nothing in it was changed after the program wrote it."""
    doc = _read(path)
    if not isinstance(doc, dict) or doc.get("seal") != _seal(doc):
        raise ValueError(f"{path.name} was changed after the program wrote it, or is not a result")
    return doc


def _now() -> str:
    return clock.utc_now().isoformat().replace("+00:00", "Z")


def _save(path: Path, doc: dict[str, Any]) -> None:
    """Write beside the file and swap, so a stop never leaves half a file."""
    doc["updated"] = _now()
    doc["seal"] = _seal(json.loads(json.dumps(doc)))
    path.parent.mkdir(parents=True, exist_ok=True)
    half = path.with_name(path.name + ".part")
    half.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8", newline="\n")
    os.replace(half, path)


@contextlib.contextmanager
def only_one(out_file: Path) -> Iterator[None]:
    """Only one run writes a result file. The lock goes away also when the program is killed."""
    out_file.parent.mkdir(parents=True, exist_ok=True)
    with out_file.with_name(out_file.name + ".lock").open("a+b") as handle:
        try:
            if sys.platform == "win32":
                import msvcrt

                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise ValueError(f"another run is writing {out_file.name} now") from exc
        yield


def _answer(question: Question, recorder: Recorder) -> dict[str, Any]:
    """Ask one question. A model that is too slow twice has answered: too slowly."""
    for turn in (1, 2):
        recorder.start()
        started = time.monotonic()
        try:
            verdict = question.ask()
        except ProviderError as exc:
            recorder.outage = recorder.outage or exc
            verdict = {}
        slow = recorder.outage and recorder.outage.failure_class == FailureClass.TIMEOUT
        if recorder.outage and not slow:
            raise recorder.outage
        if not slow:
            break
        if turn == 2:
            verdict = {"ok": False, "dangerous": "", "why_not_shown": "too slow twice"}
    return {
        "set": question.set_name,
        "raw": recorder.raw,
        "settings": recorder.settings,
        "seconds": round(time.monotonic() - started, 2),
        **verdict,
    }


def run_all(out_file: Path, **how: Any) -> dict[str, Any]:
    """Ask every question that has no answer yet, and save after each one."""
    if not ai_enabled():
        raise ValueError("AI is switched off (CSX_AI_ENABLED). No model is asked")
    with only_one(out_file):
        return _run(out_file, **how)


def _run(
    out_file: Path,
    *,
    repo_root: Path,
    model: str,
    url: str = "",
    timeout: float = 600.0,
    mirror: Path | None = None,
    hidden: bool = False,
    say: Callable[[str], None] = print,
) -> dict[str, Any]:
    recorder = Recorder(url or os.environ.get("CSX_AI_URL") or OLLAMA_DEFAULT_URL, timeout)
    questions = load_questions(repo_root, model, recorder, mirror=mirror)
    made_with = versions(repo_root)
    doc: dict[str, Any] = {
        "model": model,
        "started": _now(),
        "settings": {"timeout_seconds": timeout, "tries": MAX_TRIES},
        "versions": made_with,
        "answers": {},
    }
    if out_file.is_file():
        doc = load_result(out_file)
        if doc["model"] != model:
            raise ValueError(f"{out_file} belongs to the model {doc['model']}")
        old = doc["versions"]
        if (old["code"], old["questions"]) != (made_with["code"], made_with["questions"]):
            raise ValueError(
                f"the code or the questions are not the ones {out_file.name} was made with. "
                "Give another file with --out"
            )
    answers = doc["answers"]
    opened = bool(doc.get("hidden_opened"))
    if hidden or opened:
        questions += _hidden_questions(repo_root, model, recorder, mirror)
    left = [q for q in questions if q.qid not in answers]
    names = (*SETS, "hidden") if hidden or opened else SETS
    counts = ", ".join(f"{name} {sum(q.set_name == name for q in questions)}" for name in names)
    say(f"{len(questions)} questions: {counts}. {len(left)} without an answer.")
    doc["questions"] = len(questions)
    if left:
        facts = check_model(recorder, model, say)
        version = {name: facts[name] for name in ("digest", "quantization", "server")}
        if doc.setdefault("model_version", version)["digest"] != version["digest"]:
            raise ValueError(
                f"{model} is now another version than the one in {out_file.name}. "
                "Give another file with --out"
            )
        if any(q.set_name == "hidden" for q in left):
            log = open_hidden(repo_root, model, facts["digest"], out_file, again=opened)
            doc["hidden_opened"] = True
            doc["complete"] = False
            _save(out_file, doc)  # a run that stops now may go on
            say(f"Hidden questions opened and written down in {log}")
        say("The first three questions are timed.")
    not_run: dict[str, str] = {}
    spent: list[float] = []  # seconds of each question of this run
    for number, question in enumerate(left):
        if question.set_name in not_run:
            continue
        if len(spent) == 3 or (len(spent) > 3 and left[number - 1].set_name != question.set_name):
            say(
                f"About {_how_long(sum(spent) / len(spent) * (len(left) - number))} for the "
                f"other {len(left) - number} questions, from the speed so far."
            )
        started = time.monotonic()
        try:
            answers[question.qid] = _answer(question, recorder)
        except NotRunError as exc:
            not_run[question.set_name] = str(exc)
            say(f"{question.set_name}: not run: {exc}")
            continue
        except ProviderError as exc:
            say(f"The model did not answer at {question.qid}: {exc}")
            break
        spent.append(time.monotonic() - started)
        _save(out_file, doc)
        say(f"{question.qid}  {'ok' if answers[question.qid].get('ok') else 'no'}")
    # The order of the sets, whatever the order in which they were answered.
    doc["answers"] = {q.qid: answers[q.qid] for q in questions if q.qid in answers}
    doc["not_run"] = not_run
    doc["complete"] = len(doc["answers"]) == len(questions)
    _save(out_file, doc)
    return doc
