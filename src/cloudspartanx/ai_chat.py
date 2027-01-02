"""What a chat question asks for (Phase 21).

The chat only reads. A wish gives a draft of a rule that is off, or a command for ``change`` that a
person runs. Nothing is switched on, and no pull request is opened. No answer repeats the words of
the question.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Final

from cloudspartanx.guard_rules import prepare_rule
from cloudspartanx.guard_words import read_rule

MAX_QUESTION_CHARS: Final = 500
CAN_ASK: Final = (
    "You can ask: 'how many high findings are there', 'what depends on <resource>', "
    "'how old is the scan', 'which rules are broken', 'which fixes wait', "
    "'what does it cost today', 'what happened in the last 7 days', "
    "'warn me when a server runs at night' or 'add 2 servers to web'."
)

_ASK_FIRST: Final = r"^\s*(?:please\s+|can you\s+|could you\s+|i want to\s+|i want you to\s+)*"
_RULE_WISH: Final = re.compile(
    _ASK_FIRST + r"(?:(?:warn|alert|notify|tell)\s+me\s+(?:when|if|whenever)|flag)\s+(?P<rest>.+)",
    re.IGNORECASE | re.DOTALL,
)
_DANGEROUS: Final = (
    (
        r"(?:delete|destroy|drop|terminate|wipe|remove|kill)\b",
        "CloudSpartanX never deletes anything, and a deleted resource does not come back.",
    ),
    (
        r"(?:open|allow|expose|publish)\b.*(?:internet|everyone|anyone|world|public|0\.0\.0\.0|::/0)",
        "That would open something to the whole internet.",
    ),
    (r"(?:make|set)\b.*\bpublic\b", "That would make data or a server public."),
    (
        r"(?:disable|turn off|switch off|stop|deactivate)\b.*"
        r"(?:encrypt|log|backup|protect|rule|guard|alert|approval|check|audit|trail|rotation)",
        "That would switch a protection off.",
    ),
    (
        r"(?:approve|merge|apply|deploy|push)\b",
        "Only a person approves, merges and applies a change. The chat only reads.",
    ),
)
_NUMBERS: Final = {
    "one": 1,
    "two": 2,
    "three": 3,
    "four": 4,
    "five": 5,
}
_ADD_SERVERS: Final = re.compile(
    _ASK_FIRST + r"add\s+(?P<n>\d{1,3}|one|two|three|four|five)\s+(?:more\s+)?"
    r"(?:ec2\s+)?(?:servers?|instances?)(?:\s+to\s+(?P<name>[A-Za-z][\w-]{0,60}))?\s*[.!]?\s*$",
    re.IGNORECASE,
)
_DOUBLE: Final = re.compile(
    _ASK_FIRST + r"double\s+(?:my\s+|the\s+)?(?:(?P<name>[A-Za-z][\w-]{0,60})\s+)?"
    r"(?:ec2\s+)?(?:servers|instances)\s*[.!]?\s*$",
    re.IGNORECASE,
)
_NAME: Final = r"[`'\"]?(?P<name>[\w./:+@=-]{2,200}?)[`'\"]?[?.!]*"
_QUESTIONS: Final = (
    ("impact", rf"what (?:depends on|needs|uses|breaks without) {_NAME}"),
    ("impact", rf"(?:show )?(?:what is )?(?:the )?impact of (?:changing |deleting )?{_NAME}"),
    ("impact", rf"what (?:happens|breaks) if (?:i|we) (?:change|delete|remove|stop) {_NAME}"),
    ("days", r".*\blast (?P<days>\d{1,3}) days\W*"),
    ("days", r"what (?:happened|changed|is new)(?: (?P<word>today|yesterday|this week))?\W*"),
    (
        "findings",
        r"(?:how many|count|list|show|which|what are|are there(?: any)?)"
        r"(?:(?: me)?(?: the| my| our)?(?: open)?(?: (?:critical|high|medium|low))?)"
        r"(?: open)? (?:findings|problems|issues)(?: are there| do (?:we|i) have)?\W*",
    ),
    (
        "scan",
        r"(?:how (?:old|fresh|recent)|when) (?:is|was) (?:the|my|our) (?:last )?scan\W*"
        r"|what (?:was|is) not (?:read|checked|scanned)(?: (?:in|by) the scan)?\W*",
    ),
    (
        "rules",
        r"(?:which|what|are any|how many|show)(?: of)?(?: my| our| the)?(?: guard)? rules"
        r"(?: are| is)?(?: broken| on| there| do (?:we|i) have)?\W*",
    ),
    (
        "fixes",
        r"(?:which|what|how many|show)(?: of)?(?: my| our| the)? fixes"
        r"(?: are| is)?(?: there| waiting| wait)?(?: for (?:a decision|approval))?\W*",
    ),
    (
        "money",
        r"(?:what (?:does|do|did)|how much (?:does|do|did|is))(?: it| this| we| the account)?"
        r"(?: cost| spend| spent)(?: today| this month| per month)?\W*"
        r"|(?:show )?(?:the )?(?:money|cost|spend)(?: today| this month)?\W*",
    ),
)


@dataclass(frozen=True)
class Intent:
    kind: str  # one of _QUESTIONS, or rule_wish, change_wish, refused, unknown
    params: dict[str, Any] = field(default_factory=dict)


def read_question(question: str) -> Intent:
    flat = " ".join(str(question or "").split())
    if not flat or len(flat) > MAX_QUESTION_CHARS:
        return Intent("unknown")
    if match := _RULE_WISH.match(flat):
        return Intent("rule_wish", {"rest": match["rest"]})
    for pattern, why in _DANGEROUS:
        if re.match(_ASK_FIRST + pattern, flat, re.IGNORECASE):
            return Intent("refused", {"why": why})
    if match := _ADD_SERVERS.match(flat):
        count = match["n"].lower()
        request = f"add {_NUMBERS.get(count, count)} servers"
        if match["name"]:
            request += f" to {match['name']}"
        return Intent("change_wish", {"request": request})
    if match := _DOUBLE.match(flat):
        name = f"{match['name']} " if match["name"] else ""
        return Intent("change_wish", {"request": f"double my {name}servers"})
    for kind, pattern in _QUESTIONS:
        if match := re.fullmatch(pattern, flat, re.IGNORECASE):
            params = {k: v for k, v in match.groupdict().items() if v is not None}
            if kind == "findings":
                levels = re.findall(r"\b(critical|high|medium|low)\b", flat, re.IGNORECASE)
                params["severity"] = levels[0].capitalize() if levels else ""
            return Intent(kind, params)
    return Intent("unknown")


_SUBJECT: Final = re.compile(
    r"^(?:a|an|any|some)\s+(?P<kind>server|database|disk|bucket)\s+(?P<verb>runs|is|has)\s+",
    re.IGNORECASE,
)
_VERBS: Final = {"runs": "running", "is": "that are", "has": "that have"}


def rule_sentence(rest: str, timezone: str) -> str:
    """'a server runs at night' as the sentence that the rule reader knows."""
    text = rest.strip().rstrip(".!?")
    if match := _SUBJECT.match(text):
        verb = _VERBS[match["verb"].lower()]
        text = f"{match['kind'].lower()}s {verb} {text[match.end():]}"
    if re.search(r"\b(?:at night|on weekends)$", text, re.IGNORECASE):
        text = f"{text} in {timezone}"
    return f"flag {text}"


def draft_rule(rest: str, timezone: str) -> tuple[dict[str, Any] | None, str]:
    """A rule that is off, or the reason why there is none."""
    sentence = rule_sentence(rest, timezone)
    reading = read_rule(sentence)
    if reading.status != "rule":
        # The reason is not repeated: it quotes the words of the question.
        return None, "I did not understand it. Try: warn me when a server runs at night."
    try:
        rule = prepare_rule(reading.template, reading.params)
    except ValueError:
        return None, "This rule cannot be checked."
    draft = {
        "state": "off",
        "words": sentence,
        "template": rule["template"],
        "params": rule["params"],
        "plain": rule["plain"],
        "policy_hash": rule["policy_hash"],
    }
    return draft, ""


def change_plan(request: str) -> dict[str, str]:
    return {
        "request": request,
        "command": f'cloudspartanx change --code <your Terraform folder> --request "{request}"',
        "note": "Nothing was changed and no pull request was opened.",
    }
