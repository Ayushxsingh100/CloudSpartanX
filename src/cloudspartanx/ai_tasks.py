"""The list of AI tasks, and the answer of each one made from facts (Phase 21).

A task that is not in ``TASKS`` cannot run. The program always writes the answer itself. A model may
only add a text next to it, and ``ai_model`` throws that text away when a check fails.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final


@dataclass(frozen=True)
class Task:
    task_id: str
    name: str
    version: str
    title: str
    facts: tuple[str, ...]  # what the task may see
    answer: str  # the shape of the answer
    max_input_chars: int = 12_000
    max_output_tokens: int = 500

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.task_id,
            "name": self.name,
            "version": self.version,
            "title": self.title,
            "facts": list(self.facts),
            "answer": self.answer,
            "limits": {
                "max_input_chars": self.max_input_chars,
                "max_output_tokens": self.max_output_tokens,
            },
        }


_LIST: Final = (
    Task(
        "AI-T01",
        "finding-explained",
        "1",
        "Finding explained",
        ("the finding", "its severity, state and dates", "what the scan saw of it"),
        "text and the ID of the finding",
    ),
    Task(
        "AI-T02",
        "risk-reasons",
        "1",
        "Reasons for the risk",
        ("the saved risk score", "its lines"),
        "every factor with its points, the unknown ones, and the sum",
    ),
    Task(
        "AI-T03",
        "impact",
        "1",
        "Impact in words",
        ("the saved map of the latest scan", "how old the scan is", "what it did not read"),
        "what depends on the resource and how, and what is not known",
    ),
    Task(
        "AI-T04",
        "daily-summary",
        "1",
        "Summary of one day",
        ("finding history", "guard rules", "fixes", "scans and prices of the day"),
        "counts of new, solved and returned problems, rules, fixes, money and what was not read",
    ),
    Task(
        "AI-T05",
        "investigation",
        "1",
        "Help with an investigation",
        ("the finding", "what the latest scan read"),
        "three lists: known, not known, to look at next",
    ),
    Task(
        "AI-T06",
        "report-draft",
        "1",
        "Draft of a monthly report",
        ("finding history", "fixes", "scans and prices of the month"),
        "Markdown with Draft at the top",
    ),
    Task(
        "AI-T07",
        "rule-help",
        "1",
        "Help with a guard rule",
        ("the rule", "its made-up example cases"),
        "what it finds, what it does not find, and one example of each",
    ),
    Task(
        "AI-T08",
        "chat",
        "1",
        "Chat",
        ("the facts of the answer that the program made", "the question"),
        "text and the IDs of the sources",
    ),
)
TASKS: Final[dict[str, Task]] = {task.name: task for task in _LIST}


def task_named(name: str) -> Task:
    """The task with this name or ID. Raises ``KeyError`` for one that is not in the list."""
    for task in _LIST:
        if name in (task.name, task.task_id):
            return task
    raise KeyError(f"there is no AI task {name!r}")


@dataclass(frozen=True)
class TaskAnswer:
    text: str
    sources: tuple[str, ...] = ()
    data: dict[str, Any] = field(default_factory=dict)


def clip(value: Any, size: int = 200) -> str:
    """One line of text from stored data. It stays short and flat."""
    return " ".join(str("unknown" if value is None else value).split())[:size]


def _yes_no(value: Any) -> str:
    return "yes" if value is True else "no" if value is False else "unknown"


def _finding_source(finding: Mapping[str, Any]) -> str:
    return f"finding:{finding['id']}"


def _factors(finding: Mapping[str, Any]) -> Mapping[str, Any]:
    details = finding.get("risk_details") or {}
    return details if isinstance(details, Mapping) else {}


def _exposure(finding: Mapping[str, Any], name: str) -> bool | None:
    for item in _factors(finding).get("line_items") or []:
        if item.get("factor") == name:
            return None if item.get("unknown") else bool(item.get("points"))
    return None


def explain_finding(facts: Mapping[str, Any]) -> TaskAnswer:
    f = facts["finding"]
    score = f"at least {f['risk_score']}" if f.get("risk_at_least") else str(f["risk_score"])
    lines = [
        f"{clip(f['rule'])}, severity {clip(f['severity'])}, state {clip(f['state'])}.",
        f"Where: {clip(f['resource_key'])}",
        f"Cause: {clip(f['cause'])}",
        f"Risk score: {score} of 100.",
        f"Open to the internet: {_yes_no(_exposure(f, 'internet_reachable'))}.",
        f"Reaches a database: {_yes_no(_exposure(f, 'reaches_db'))}.",
        f"First seen {clip(f['first_seen_at'])}, last seen {clip(f['last_seen_at'])}.",
    ]
    return TaskAnswer("\n".join(lines), (_finding_source(f),))


_FACTOR_WORDS: Final = {
    "internet_reachable": "it can be reached from the internet",
    "reaches_db": "it reaches a database",
    "sensitive_data": "it holds sensitive data",
    "severity": "its severity",
}


def risk_reasons(facts: Mapping[str, Any]) -> TaskAnswer:
    f = facts["finding"]
    details = _factors(f)
    factors, lines = [], []
    for item in details.get("line_items") or []:
        name = str(item.get("factor"))
        unknown = bool(item.get("unknown")) or name == "severity:unknown"
        points = int(item.get("points") or 0)
        factors.append({"factor": name, "points": points, "unknown": unknown})
        kind, _, level = name.partition(":")
        words = f"severity {level}" if kind == "severity" else _FACTOR_WORDS.get(name, name)
        state = "unknown, adds nothing yet" if unknown else f"{points} points"
        if not unknown and kind != "severity":
            words = f"{words}: {'yes' if points else 'no'}"
        lines.append(f"- {words}: {state}")
    total = sum(x["points"] for x in factors)
    score = int(f["risk_score"])
    if not factors:
        lines.append("- The lines of this score were not saved.")
    end = f"The points add up to {total}."
    if factors and total != score:
        end = f"The points add up to {total}, and a score is at most 100."
    head = f"Risk score {score} of 100"
    if any(x["unknown"] for x in factors):
        head = f"Risk score at least {score} of 100"
    text = "\n".join([f"{head}, for {clip(f['rule'])} on {clip(f['resource_key'])}.", *lines, end])
    data = {"score": score, "sum": total, "factors": factors}
    return TaskAnswer(text, (_finding_source(f),), data)


_EDGE_WORDS: Final = "through"


def impact_words(facts: Mapping[str, Any]) -> TaskAnswer:
    impact = facts.get("impact")
    key = clip(facts["resource_key"])
    if impact is None:
        return TaskAnswer(
            f"There is no scan of this project yet, so it is not known what depends on {key}.",
            (),
            {"known": False},
        )
    dependents = [*impact["direct"], *impact["indirect"]]
    lines = []
    for item in dependents[:30]:
        how = "directly" if item in impact["direct"] else "indirectly"
        what = clip(item.get("resource_type") or item.get("kind"))
        lines.append(
            f"- {what} {clip(item['key'])} depends on it {how} "
            f"({_EDGE_WORDS} {clip(item.get('edge_type') or 'an unknown link')})"
        )
    if len(dependents) > 30:
        lines.append(f"- and {len(dependents) - 30} more")
    gaps = [clip(reason) for reason in impact.get("incomplete_reasons") or []]
    if impact.get("unknown"):
        gaps.append(f"{len(impact['unknown'])} linked resource(s) were not read")
    if impact.get("truncated_reason"):
        gaps.append(clip(impact["truncated_reason"]))
    if impact.get("not_covered"):
        gaps.append(f"kinds of resources that no scan reads: {clip(impact['not_covered'])}")
    stale = facts.get("scan_state") != "fresh"
    if stale:
        gaps.append(f"the scan is {clip(facts.get('scan_state'))}")
    if dependents:
        head = f"{len(dependents)} resource(s) depend on {key}."
    elif gaps or not impact.get("complete"):
        head = (
            f"No dependent resource of {key} was found in what was read. "
            "That does not show that there is none."
        )
    else:
        head = f"The saved map shows no resource that depends on {key}."
    lines += [f"Not known: {gap}." for gap in gaps]
    sources = (f"snapshot:{facts['snapshot_id']}",)
    data = {"dependents": len(dependents), "known": not gaps}
    return TaskAnswer("\n".join([head, *lines]), sources, data)


def daily_summary(facts: Mapping[str, Any]) -> TaskAnswer:
    lines = [f"Day {facts['day']} ({facts['timezone']})."]
    if not facts["scans"]:
        lines.append("There was no scan on this day, so nothing new could be seen.")
    else:
        lines.append(f"Scans: {len(facts['scans'])}.")
    lines += [
        f"New problems: {len(facts['new'])}.",
        f"Solved problems: {len(facts['solved'])}.",
        f"Returned problems: {len(facts['returned'])}.",
        f"Broken guard rules: {len(facts['broken_rules'])}.",
        f"Fixes that wait for a decision: {len(facts['waiting_fixes'])}.",
    ]
    money = facts["money"]
    if money["cost_usd"] is None:
        lines.append("Money of the day: unknown, there is no data for this day.")
    else:
        least = "at least " if money["at_least"] else ""
        lines.append(
            f"Money of the day: {least}${money['cost_usd']} "
            f"(data for {money['hours']} hours, an estimate)."
        )
    for gap in facts["not_read"]:
        lines.append(f"Not read: {clip(gap)}.")
    sources = [f"snapshot:{s}" for s in facts["scans"]]
    sources += [f"finding:{i}" for i in (*facts["new"], *facts["solved"], *facts["returned"])]
    sources += [f"fix:{i}" for i in facts["waiting_fixes"]]
    sources += [f"rule:{i}" for i in facts["broken_rules"]]
    data = {
        name: len(facts[name])
        for name in ("new", "solved", "returned", "broken_rules", "waiting_fixes")
    }
    data["money"] = money
    return TaskAnswer("\n".join(lines), tuple(dict.fromkeys(sources)), data)


_NEXT_STEPS: Final = (
    ("internet_reachable", "Check in the scan or in AWS if this resource has a public address."),
    ("reaches_db", "Check which security groups let this resource reach a database."),
    ("sensitive_data", "Ask the owner what data this resource holds."),
)


def investigation(facts: Mapping[str, Any]) -> TaskAnswer:
    f = facts["finding"]
    known = [
        f"The rule {clip(f['rule'])} is broken on {clip(f['resource_key'])}.",
        f"Severity {clip(f['severity'])}, state {clip(f['state'])}.",
        f"First seen {clip(f['first_seen_at'])}, last seen {clip(f['last_seen_at'])}.",
        f"Cause: {clip(f['cause'])}",
    ]
    unknown, check_next = [], []
    for name, step in _NEXT_STEPS:
        value = _exposure(f, name)
        if value is None:
            unknown.append(f"If {_FACTOR_WORDS[name]}.")
            check_next.append(step)
        else:
            known.append(f"{_FACTOR_WORDS[name].capitalize()}: {_yes_no(value)}.")
    for gap in facts["not_read"]:
        unknown.append(f"What the latest scan did not read: {clip(gap)}.")
        check_next.append(f"Give the scan the right to read {clip(gap)} and scan again.")
    unknown.append("Who made the setting and why: a scan does not show that.")
    check_next.append("Ask the owner of the resource why the setting is there.")
    guesses = []
    if _exposure(f, "internet_reachable") is True:
        guesses.append("Guess: people or programs on the internet can try to use this.")
    if f["state"] == "reopened":
        guesses.append("Guess: something sets it back, for example code that was not repaired.")
        check_next.append("Compare the Terraform code with the setting in AWS.")
    check_next.append("Scan again after a change, to see if the problem is gone.")
    sections = (("Known", known), ("Not known", unknown), ("To look at next", check_next + guesses))
    text = "\n".join(
        line for title, items in sections for line in [f"{title}:", *[f"- {i}" for i in items]]
    )
    data = {"known": known, "not_known": unknown, "next": check_next, "guesses": guesses}
    return TaskAnswer(text, (_finding_source(f),), data)


_REPORT_ROWS: Final = (
    ("scans", "Scans"),
    ("new", "New problems"),
    ("solved", "Solved problems"),
    ("returned", "Returned problems"),
    ("open_at_end", "Open problems at the end"),
    ("fixes_registered", "Fixes registered"),
    ("fixes_approved", "Fixes approved"),
    ("fixes_trusted", "Fixes proven by a second scan"),
)


def report_draft(facts: Mapping[str, Any]) -> TaskAnswer:
    months: Sequence[Mapping[str, Any]] = facts["months"]
    first = months[0]
    head = " | ".join(m["month"] for m in months)
    lines = [
        f"# Draft: report for {first['month']}",
        "",
        "Draft. A person must read it before it is used.",
        "",
        f"| | {head} |",
        "|---|" + "---|" * len(months),
    ]
    for name, title in _REPORT_ROWS:
        lines.append(f"| {title} | " + " | ".join(str(m[name]) for m in months) + " |")
    for severity in ("Critical", "High", "Medium", "Low"):
        values = " | ".join(str(m["by_severity"].get(severity, 0)) for m in months)
        lines.append(f"| Open at the end, {severity} | {values} |")
    money = []
    for m in months:
        cost = m["money"]
        if cost["cost_usd"] is None:
            money.append("unknown")
        else:
            money.append(("at least " if cost["at_least"] else "") + f"${cost['cost_usd']}")
    lines.append("| Money (estimate) | " + " | ".join(money) + " |")
    for m in months:
        lines += ["", f"## Days without a scan in {m['month']}", ""]
        lines.append(", ".join(m["missing_days"]) if m["missing_days"] else "None.")
    data = {"months": [{k: m[k] for k in (*dict(_REPORT_ROWS), "month", "money")} for m in months]}
    sources = tuple(f"snapshot:{s}" for m in months for s in m["snapshot_ids"][:5])
    return TaskAnswer("\n".join(lines) + "\n", sources or (f"project:{facts['project_id']}",), data)


_MISSES: Final = {
    "max_hours": "how busy a server was, and servers that were stopped and started again",
    "runs_at_night": "what a server did during the day, and databases",
    "runs_on_weekends": "what a server did on work days, and databases",
    "instance_type": "what a server really uses of its size",
    "unattached_disk": "disks that are attached but never read",
    "open_port": "ports that only private networks reach, and traffic that goes out",
    "outside_regions": "regions that were not scanned",
    "missing_tag": "a tag with a wrong value",
    "expired": "dates that are written in another form",
    "public_database": "a database that is reached through a server",
}


def rule_help(facts: Mapping[str, Any]) -> TaskAnswer:
    rule = facts["rule"]
    lines = [f"What it finds: {clip(rule['plain'], 400)}"]
    misses = _MISSES.get(rule["template"], "anything that this sentence does not name")
    lines.append(f"What it does not find: {misses}.")
    lines.append("It also says nothing about what a scan could not read: that is Not checked.")
    for title, label in (("Example that it finds", "found"), ("Example that is fine", "clean")):
        case = facts["examples"].get(label)
        if case is None:
            lines.append(f"{title}: there is no such made-up case.")
        else:
            values = ", ".join(f"{k}={clip(v, 60)}" for k, v in sorted(case["resource"].items()))
            lines.append(f"{title} ({clip(case['case'])}): {clip(values, 300)}")
    return TaskAnswer("\n".join(lines), (f"rule:{rule['id']}",), {"examples": facts["examples"]})


ANSWERS: Final[dict[str, Callable[[Mapping[str, Any]], TaskAnswer]]] = {
    "finding-explained": explain_finding,
    "risk-reasons": risk_reasons,
    "impact": impact_words,
    "daily-summary": daily_summary,
    "investigation": investigation,
    "report-draft": report_draft,
    "rule-help": rule_help,
}
