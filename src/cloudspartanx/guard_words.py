"""Read a guard rule in plain English, without AI.

Adapted from Ward (https://github.com/Vanshdeep001/Ward) by Vanshdeep Srivastava,
files templates.py, clarify.py, router.py and targets.py in backend/app/compiler.
Used with the author's permission. See third_party/ward/README.md.

The idea and many of the sentence patterns come from there. What is different here: nothing is
guessed. A word that is not understood, an exception, a second rule in the same sentence or a
wish in the other direction gives a question.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Final
from zoneinfo import ZoneInfo

from cloudspartanx.guard_clouds import CLOUDS, NAMES, region_clouds
from cloudspartanx.guard_inputs import READS_FOR_RESOURCE, check_policy_on_snapshot, guard_resources
from cloudspartanx.guard_policy import ID_FIELDS
from cloudspartanx.guard_templates import build_from_template
from cloudspartanx.snapshot import SNAPSHOT_TAGS

MAX_RULE_CHARS: Final = 300


@dataclass(frozen=True)
class RuleReading:
    status: str  # "rule" | "question" | "refused"
    message: str = ""
    template: str = ""
    params: dict[str, Any] = field(default_factory=dict)
    options: tuple[dict[str, Any], ...] = ()
    about_cloud: bool = False  # the question is about which cloud: no model may answer it


_NUMBER_WORDS: Final[dict[str, int]] = {
    "one": 1,
    "two": 2,
    "three": 3,
    "four": 4,
    "five": 5,
    "six": 6,
    "seven": 7,
    "eight": 8,
    "nine": 9,
    "ten": 10,
    "eleven": 11,
    "twelve": 12,
    "fifteen": 15,
    "eighteen": 18,
    "twenty": 20,
    "twenty-four": 24,
    "twenty four": 24,
    "thirty": 30,
    "forty-eight": 48,
    "forty eight": 48,
}
_PHRASES: Final[tuple[tuple[str, str], ...]] = (
    (r"half (?:a|an) day", "12 hours"),
    (r"(?:an|a) hour", "1 hours"),
    (r"(?:a|one) (?:full )?day", "24 hours"),
    (r"(?:a|one) (?:full )?week", "168 hours"),
    (r"a fortnight", "14 days"),
)
# Other ways to say the same. Each one keeps the direction of the sentence.
_SYNONYMS: Final[tuple[tuple[str, str], ...]] = (
    (r"(?:please |we want to |i want to |make sure |ensure )(?:that )?", " "),
    (r"let me know (?:about|when|if)|spot|(?:we|i) (?:want to )?know when", "flag"),
    (r"(?:is|are) (?:an? )?(?:waste|violation|mistake|data leak|too long|forbidden)", "flag"),
    (r"(?:needs?|must have) (?:a )?review", "flag"),
    (r"(?:must|should) be (?:reviewed|flagged|reported|stopped|deleted|removed)", "flag"),
    (r"nobody (?:should|may|must) leave", "never leave"),
    (r"(?:the )?(?:whole|entire|public) (?:internet|world)|any ip|all addresses", "internet"),
    (r"public (?:ip|endpoint)|internet-facing", "public"),
    (r"public access must be (?:disabled|off|blocked)", "must not be public"),
    (r"exposing|exposes", "expose"),
    (r"opens|opening", "open"),
    (r"letting", "allow"),
    (r"can be reached|reach", "reachable"),
    (r"remote desktop", "rdp"),
    (r"at a stretch|of continuous|continuously|any more|at all", " "),
    (r"above", "over"),
    (r"switched off", "turned off"),
    (r"passes the", "exceeds"),
    (r"(?:is|are) restricted to|restrict(?:ed)?", "limited"),
    (r"approved|launched", "allowed"),
)
_NUM: Final = r"(\d+(?:\.\d+)?)"
_DURATION: Final = re.compile(rf"{_NUM}\s*(hours?|hrs?|h|minutes?|mins?|days?|d|weeks?)\b")
_UNIT_HOURS: Final = {"h": 1.0, "m": 1 / 60, "d": 24.0, "w": 168.0}
_TYPE: Final = re.compile(
    r"\b[a-z][a-z0-9-]{0,12}\.(?:nano|micro|small|medium|large|metal|\d{0,2}xlarge)\b"
)
_ID: Final = re.compile(r"\b(?:i|vol|sg)-[0-9a-z]{4,}\b")
_PORT_NAMES: Final[dict[str, int]] = {
    "ssh": 22,
    "rdp": 3389,
    "mysql": 3306,
    "postgres": 5432,
    "postgresql": 5432,
    "redis": 6379,
    "mongodb": 27017,
    "elasticsearch": 9200,
    "ftp": 21,
    "telnet": 23,
}
_SERVER: Final = r"(?:servers?|instances?|machines?|vms?|boxes|box|ec2|compute)"
_GPU: Final = r"(?:gpus?|accelerators?)"
_DB: Final = r"(?:rds|databases?|dbs?)"
_DISK: Final = r"(?:ebs|volumes?|disks?)"
_BUCKET: Final = r"(?:s3|buckets?)"
_KIND_WORDS: Final[dict[str, str]] = {
    "aws.ec2": rf"(?:{_SERVER}|{_GPU})",
    "aws.ebs": _DISK,
    "aws.rds": _DB,
    "aws.security-group": r"(?:security groups?|sgs?|firewalls?)",
    "aws.s3": _BUCKET,
}
_SUBJECT: Final[dict[str, str]] = {
    "aws.ec2": "server",
    "aws.ebs": "volume",
    "aws.rds": "database",
    "aws.security-group": "security group",
    "aws.s3": "bucket",
}
_FIND: Final = (
    r"(?:flag(?:ged)?|report|find|alert|warn|notify|show|list|detect|catch|tell|stop(?:ped)?|kill|"
    r"shut|closed?|turn(?:ed)? off|forbid|block(?:ed)?|prevent|avoid|remove|delete|clean)"
)
_NO: Final = r"(?:no|never|not|nothing|none|without|cannot)"
_MUST: Final = r"(?:must|should|shall|has to|have to|needs?|requires?|required|mandatory|always)"

# Every word that the patterns below understand. Any other word gives a question.
_KNOWN_TEXT: Final = (
    "a an the my our any all every each anything everything nothing something that which who is "
    "are be been being it its their them of in on to for from with at and or me us you i we if "
    "aws cloud account resource resources rule please "
    "no not never none without cannot must should shall has have had to need needs require "
    "requires required mandatory always may can will do does "
    "flag flagged report find alert warn notify show list detect catch tell stop stopped kill "
    "shut down close closed forbid block blocked blocks prevent avoid remove delete "
    "clean up turn turned off about when keep this go inbound "
    "server servers instance instances machine machines vm vms box boxes ec2 compute gpu gpus "
    "accelerator accelerators "
    "rds database databases db dbs ebs volume volumes disk disks s3 bucket buckets storage data "
    "security group groups sg sgs firewall firewalls port ports ssh rdp mysql postgres "
    "postgresql redis mongodb elasticsearch ftp telnet "
    "run runs running runtime uptime stay stays still left longer more than over exceed exceeds "
    "beyond past after within max maximum most limit limited only hour hours hr hrs h minute "
    "minutes min mins day days d week weeks old older kept live "
    "allowed allow permitted type types size sizes use used other but "
    "public publicly private internet world everyone everybody anyone anywhere open opened "
    "exposed expose reachable accessible access "
    "encrypted encryption unencrypted encrypt default rest "
    "backup backups backed retention keep least minimum daily automatic automated "
    "deletion protection protected "
    "unattached detached orphaned attached "
    "name names named called bigger larger smaller permit"
)
_KNOWN: Final[frozenset[str]] = frozenset(_KNOWN_TEXT.split())
_EXCEPTIONS: Final = re.compile(
    r"\b(?:except|unless|besides|apart from|excluding|outside|non-?production|weekends?|weekdays?|"
    r"nights?|office hours|during|between|until|monday|tuesday|wednesday|thursday|friday|saturday|"
    r"sunday)\b"
)
_LOOKS_LIKE_QUESTION: Final = re.compile(
    r"^\s*(?:what|why|how|who|where|which|is|are|can|could|does|did|would|will|explain|describe)\b"
    r"|\?\s*$"
)
# What a sentence talks about, next to the kind of resource. A rule that is read as one subject
# must not also mention another one: "no public server may run longer" is more than a time limit.
_SUBJECT_WORDS: Final[dict[str, str]] = {
    "public": r"(?:public|publicly|private|internet|world|everyone|everybody|anyone|anywhere"
    r"|exposed?|reachable|accessible)",
    "port": rf"(?:ports?|{'|'.join(_PORT_NAMES)}|{_KIND_WORDS['aws.security-group']})",
    "encryption": r"(?:unencrypted|encrypted|encryption|encrypt)",
    "backup": r"(?:backups?|backed up|retention)",
    "protection": r"(?:deletion|protection|protected)",
    "attached": r"(?:unattached|detached|orphaned|attached)",
    "type": r"(?:types?|sizes?|bigger|larger|smaller)",
    "name": r"(?:names?|named|called)",
    "gpu": _GPU,
    "database": _DB,
    "disk": _DISK,
    "bucket": _BUCKET,
}
_MAY_MENTION: Final[dict[str, set[str]]] = {
    "gpu_max_hours": {"gpu"},
    "max_hours": set(),
    "max_instance_type": {"type"},
    "no_open_port": {"public", "port", "database"},
    "unattached_volume": {"attached", "disk"},
    "name_matches_pattern": {"name"},
    "rds_encrypted": {"encryption", "database"},
    "ebs_encrypted": {"encryption", "disk"},
    "s3_encrypted": {"encryption", "bucket"},
    "no_public_rds": {"public", "database"},
    "s3_block_public": {"public", "bucket"},
    "rds_deletion_protection": {"protection", "database"},
    "rds_min_backup_days": {"backup", "database"},
}
_CANNOT_SEE: Final[tuple[tuple[str, str], ...]] = (
    (
        r"\b(?:idle|unused|not used|cpu|utili[sz]ation|traffic|requests?|slow|memory usage)\b",
        "A scan reads settings and not how much something is used.",
    ),
    (
        r"\b(?:tag|tags|tagged|untagged)\b",
        "A tag rule is written like this: 'flag servers without an Owner tag'.",
    ),
    (
        r"\b(?:regions?|[a-z]{2}-[a-z]+-\d)\b",
        "A region rule is written like this: 'flag servers outside eu-west-1'.",
    ),
    (
        r"\b(?:costs?|costing|expensive|cheap|price|spend|spending|bill|budget|dollars?|usd|rupees?|inr)"
        r"\b|[$\u20b9\u20ac]",
        "Prices are not part of a scan yet, so a rule about money cannot be checked.",
    ),
)
_VAGUE_TIME: Final = re.compile(r"\b(?:too long|a long time|long-running|overnight|forever)\b")


def _question(message: str, options: tuple[dict[str, Any], ...] = ()) -> RuleReading:
    return RuleReading("question", message, options=options)


def _normal(text: str) -> str:
    low = re.sub(r"\s+", " ", text.lower().replace("\u2019", "'")).strip().rstrip(".!")
    low = re.sub(
        r"\b(?:do not|don't|never|must not|should not|cannot|can't) (?:allow|permit)\b", "no", low
    )
    low = re.sub(r"\b(?:mustn't|must not)\b", "must not", low)
    low = re.sub(r"\b(?:shouldn't|should not)\b", "should not", low)
    low = re.sub(r"\b(?:isn't|aren't|doesn't|don't|can't)\b", "not", low)
    low = low.replace("—", " ").replace("0.0.0.0/0", "internet").replace("::/0", "internet")
    for pattern, to in (*_PHRASES, *_SYNONYMS):
        low = re.sub(rf"\b(?:{pattern})(?!\w)", to, low)
    low = re.sub(r"\b(on|inbound|open) (\d{2,5})\b(?! ?(?:h|m|d|w))", r"\1 port \2", low)
    low = re.sub(r"\s+", " ", low).strip()
    words = "|".join(sorted(map(re.escape, _NUMBER_WORDS), key=len, reverse=True))
    return re.sub(
        rf"\b({words})\b(?= (?:hours?|hrs?|days?|weeks?|minutes?|mins?)\b)",
        lambda m: str(_NUMBER_WORDS[m.group(1)]),
        low,
    )


def _has(pattern: str, text: str) -> bool:
    return re.search(rf"\b{pattern}\b", text) is not None


def _matches_now(template: str, params: dict[str, Any], snapshot: dict[str, Any] | None) -> Any:
    """How many resources a choice would find in this snapshot (None when it cannot be told)."""
    if snapshot is None:
        return None
    policy = build_from_template(template, params).policy
    assert policy is not None
    found = check_policy_on_snapshot(policy, snapshot, now=datetime.now(UTC))
    reads_ok = all(state == "complete" for state in found["reads"].values())
    return len(found["breaches"]) if reads_ok and not found["not_checked"] else None


def _runtime(low: str, snapshot: dict[str, Any] | None) -> RuleReading | None:
    gpu, server = _has(_GPU, low), _has(rf"(?:{_SERVER}|anything|everything|nothing)", low)
    durations = _DURATION.findall(low)
    talks_time = durations or _VAGUE_TIME.search(low)
    if not (gpu or server) or not talks_time or _has(_DISK, low) or _has(_DB, low):
        return None
    template = "gpu_max_hours" if gpu else "max_hours"
    if not durations:
        options = tuple(
            {
                "label": f"more than {hours} hours",
                "template": template,
                "params": {"hours": hours},
                "matches": _matches_now(template, {"hours": hours}, snapshot),
            }
            for hours in (2, 6, 24)
        )
        return _question("How long is too long?", options)
    if len(durations) > 1:
        return _question("The rule has two times. Write one rule for each.")
    wrong_way = "Should it find servers that run too long? Write 'no longer than ... hours'."
    if _has(r"(?:at least|minimum|less than|under|younger|no less)", low):
        return _question(wrong_way)
    negative, find = _has(_NO, low), _has(_FIND, low)
    more = _has(r"(?:(?:more|longer|older) than|over|exceeds?|beyond|past|after)", low)
    limit = _has(r"(?:within|max|maximum|at most|limit|limited)", low)
    no_longer = _has(r"no (?:more|longer|older) than", low)
    if no_longer:
        clear = not find
    elif more or (not limit and _has(r"for", low)):
        # "No server may run longer" and "flag servers that run longer", but not both or neither.
        clear = negative != find
    else:
        tells = _has(r"(?:flag|warn|alert|tell|notify|report|show|find|list)", low)
        clear = limit and not negative and not tells
    if not clear:
        return _question(wrong_way)
    amount, unit = durations[0]
    return RuleReading(
        "rule", template=template, params={"hours": float(amount) * _UNIT_HOURS[unit[0]]}
    )


def _instance_type(low: str) -> RuleReading | None:
    types = list(dict.fromkeys(_TYPE.findall(low)))
    if not types:
        return None
    if _has(_GPU, low):
        return _question(
            "A list of allowed types is for all servers. Write it without the word GPU."
        )
    if _has(r"(?:larger|bigger|smaller|up to|at least)", low):
        return _question("Name every type that is allowed. I do not guess which types are smaller.")
    negative, find = _has(_NO, low), _has(_FIND, low)
    if _has(r"(?:nothing but|no other)", low):
        clear = not find
    elif _has(r"other than", low):
        clear = negative != find
    elif find and re.search(rf"\bnot (?:an? )?{_TYPE.pattern[2:]}", low):
        clear = True
    else:
        clear = (
            not negative and not find and _has(r"(?:only|limited|(?:must|should) (?:be|use))", low)
        )
    if not clear:
        return _question("I can check a list of allowed types. Write 'only ... is allowed'.")
    return RuleReading("rule", template="max_instance_type", params={"allowed_types": types})


def _unattached(low: str) -> RuleReading | None:
    if not _has(_DISK, low) or not _has(_SUBJECT_WORDS["attached"], low):
        return None
    if _DURATION.search(low):
        return _question(
            "A scan does not say since when a disk is unattached. Write the rule without a time."
        )
    loose = r"(?:unattached|detached|orphaned|not attached|attached to nothing)"
    rest = re.sub(rf"\b{loose}\b", " ", low)
    negative, find = _has(_NO, rest), _has(_FIND, rest)
    if _has(loose, low):
        clear = negative != find
    else:
        clear = _has(rf"{_MUST} be attached", low) and not negative and not find
    if not clear:
        return _question("Should it find disks attached to nothing? Write 'flag unattached disks'.")
    return RuleReading("rule", template="unattached_volume")


def _wants_private(low: str) -> bool | None:
    """True: must not be public. None: no word about it. False: the direction is not clear."""
    if not _has(
        r"(?:public|publicly|internet|world|everyone|everybody|anyone|anywhere|private)", low
    ):
        return None
    negative = _has(_NO, low)
    if _has(rf"{_MUST} (?:be |stay |remain )?(?:private|closed|blocked|block)", low):
        return not negative
    if _has(r"private", low):
        return False
    return _has(_NO, low) != _has(_FIND, low)


def _wants_setting(low: str, good: str, bad: str) -> bool:
    """Does the sentence ask for a setting, and only in that direction?"""
    rest = re.sub(rf"\b(?:{bad})\b", " ", low)
    negative, find = _has(_NO, rest), _has(_FIND, rest)
    if rest != low:
        return negative != find
    wish = _has(rf"(?:{_MUST}|every|all|only)", low)
    return _has(rf"(?:{good})", low) and wish and not negative and not find


def _settings(low: str) -> list[RuleReading]:
    found: list[RuleReading] = []
    disk, db, bucket = _has(_DISK, low), _has(_DB, low), _has(_BUCKET, low)
    if not (disk or db or bucket):
        return found
    if re.search(r"encrypt", low):
        good = r"encrypted|encryption|encrypt"
        bad = (
            r"unencrypted|not encrypted|without (?:default )?encryption|no (?:default )?encryption"
        )
        template = "rds_encrypted" if db else "ebs_encrypted" if disk else "s3_encrypted"
        if [disk, db, bucket].count(True) > 1:
            found.append(_question("Write one rule for each kind of resource."))
        elif _wants_setting(low, good, bad):
            found.append(RuleReading("rule", template=template))
        else:
            found.append(
                _question("Must it be encrypted? Write 'all databases must be encrypted'.")
            )
    if db and re.search(r"\bdeletion protection\b|\bprotected\b", low):
        bad = r"without deletion protection|no deletion protection|not protected"
        if _wants_setting(low, r"deletion protection|protected", bad):
            found.append(RuleReading("rule", template="rds_deletion_protection"))
        else:
            found.append(_question("Write 'databases must have deletion protection'."))
    if db and re.search(r"\bback(?:ups?|ed up)\b", low):
        days = _DURATION.findall(low)
        kind = r"(?:daily |automatic |automated )?backups?"
        bad = rf"without {kind}|no {kind}|not backed up"
        if (
            _has(r"(?:at most|maximum|max|more than|over|longer than|less than)", low)
            or len(days) > 1
        ):
            found.append(_question("How many days must backups be kept at least?"))
        elif not _wants_setting(low, r"backups?|backed up|keep", bad):
            found.append(_question("Write 'databases must keep backups for at least 7 days'."))
        else:
            hours = float(days[0][0]) * _UNIT_HOURS[days[0][1][0]] if days else 24.0
            if hours % 24 or not 24 <= hours <= 35 * 24:
                found.append(_question("Backups are kept for 1 to 35 whole days. How many days?"))
            else:
                params = {"min_days": int(hours // 24)}
                found.append(RuleReading("rule", template="rds_min_backup_days", params=params))
    private = _wants_private(low)
    if private is not None and not _has(r"ports?", low) and (db or bucket):
        if db and bucket:
            found.append(_question("Write one rule for each kind of resource."))
        elif private:
            template = "no_public_rds" if db else "s3_block_public"
            found.append(RuleReading("rule", template=template))
        else:
            found.append(_question("Must it be private? Write 'no database may be public'."))
    return found


def _open_port(low: str) -> RuleReading | None:
    named = {port for word, port in _PORT_NAMES.items() if _has(word, low)}
    numbers = {int(n) for n in re.findall(r"\bports? (\d{1,5})\b", low)}
    if not named and not _has(rf"(?:ports?|{_KIND_WORDS['aws.security-group']})", low):
        return None
    ports = named | numbers
    private = _wants_private(low)
    if private is None and _has(r"open|opened|exposed", low):
        return _question("Open to whom? Write 'port 22 must not be open to the internet'.")
    if len(ports) != 1:
        return _question("Which port? Write one rule for each port, for example port 22.")
    if not private:
        return _question("Must it be closed? Write 'port 22 must not be open to the internet'.")
    return RuleReading("rule", template="no_open_port", params={"port": ports.pop()})


def _name_rule(text: str, low: str) -> tuple[RuleReading | None, str]:
    """'Server names must start with prod-'. The name part keeps its own upper and lower case."""
    match = re.search(
        r"""\b(?:must|should)\s+(start|begin|end)s?\s+with\s+["']?([\w.-]{0,59}[\w-])["']?\s*[.!]?\s*$""",
        text,
        re.IGNORECASE,
    )
    if not match or not _has(r"names?", low):
        return None, low
    rest = _normal(text[: match.start()])
    if _has(rf"(?:{_DB}|{_DISK}|{_BUCKET}|{_KIND_WORDS['aws.security-group']}|{_NO})", rest):
        return (
            _question("Name rules are for servers only: 'server names must start with prod-'."),
            rest,
        )
    part = re.escape(match.group(2))
    pattern = f"^{part}" if match.group(1).lower() != "end" else f"{part}$"
    return RuleReading("rule", template="name_matches_pattern", params={"pattern": pattern}), rest


def _find_named(
    low: str, snapshot: dict[str, Any] | None
) -> tuple[str, list[str], str, RuleReading | None]:
    """Look up named resources. Returns (text without names, ids, resource, question)."""
    ids_written = _ID.findall(low)
    if snapshot is None:
        if ids_written:
            return (
                low,
                [],
                "",
                _question("Give a snapshot too, so that the resource can be looked up."),
            )
        return low, [], "", None
    entries: list[tuple[str, str, str]] = []  # (resource kind, id, name)
    for kind, id_field in ID_FIELDS.items():
        if kind in READS_FOR_RESOURCE:
            for res in guard_resources(snapshot, kind):
                name = res.get("GroupName") or res.get("Name") or ""
                entries.append((kind, str(res.get(id_field) or ""), str(name)))
    spans: list[tuple[int, int, list[tuple[str, str, str]]]] = []
    for match in _ID.finditer(low):
        hits = [e for e in entries if e[1].lower() == match.group(0)]
        if not hits:
            return low, [], "", _question(f"{match.group(0)} is not in the latest scan.")
        spans.append((*match.span(), hits))
    names: dict[str, list[tuple[str, str, str]]] = {}
    for entry in entries:
        for word in {
            entry[2].lower(),
            entry[1].lower() if entry[0] in ("aws.rds", "aws.s3") else "",
        }:
            if len(word) >= 3:
                names.setdefault(word, []).append(entry)
    kinds = "|".join(_KIND_WORDS.values())
    for name in sorted(names, key=len, reverse=True):
        for match in re.finditer(rf"(?<![\w-]){re.escape(name)}(?![\w-])", low):
            if any(match.start() < end and start < match.end() for start, end, _ in spans):
                continue
            before, after = low[: match.start()], low[match.end() :]
            cued = re.search(r"\b(?:my|our|the|named|called) [\"']?$", before) and re.match(
                rf"[\"']? (?:{kinds})\b", after
            )
            # A common word is a name only when the sentence points at one resource.
            if name in _KNOWN and not cued:
                continue
            spans.append((*match.span(), names[name]))
    if not spans:
        return low, [], "", None
    mentioned = {kind for kind, words in _KIND_WORDS.items() if _has(words, low)}
    chosen: list[tuple[str, str, str]] = []
    for start, end, hits in spans:
        narrowed = [h for h in dict.fromkeys(hits) if h[0] in mentioned] or list(
            dict.fromkeys(hits)
        )
        if len(narrowed) > 1:
            options = tuple({"label": f"{h[2] or h[1]} ({h[1]})", "id": h[1]} for h in narrowed)
            return (
                low,
                [],
                "",
                _question(
                    f"'{low[start:end]}' is more than one resource. Write the ID of one of them.",
                    options,
                ),
            )
        chosen.append(narrowed[0])
    if len({c[0] for c in chosen}) > 1:
        return low, [], "", _question("Write one rule for each kind of resource.")
    kind = chosen[0][0]
    out = low
    for start, end, _ in sorted(spans, reverse=True):
        out = f"{out[:start]} {_SUBJECT[kind]} {out[end:]}"
    return re.sub(r"\s+", " ", out).strip(), sorted({c[1] for c in chosen}), kind, None


# Rules about time of day, tags and regions. Only these whole sentences are read: a sentence
# with one word more goes the usual way and gives a question.
_ASK: Final = r"(?:please )?(?:flag|report|find|list|show|alert me (?:on|about)|warn me about)"
_WHAT: Final = r"(?P<live>non-?production )?(?P<kind>servers|instances|databases|disks|volumes)"
_RUN: Final = r"(?: (?:that are |that |which are )?(?:running|run))"
_ZONE: Final = r"(?: (?:in|in the time zone) (?P<zone>[A-Za-z]+(?:/[A-Za-z_+-]+)+|UTC))?"
_TIMED: Final = (
    ("runs_at_night", rf"{_ASK} {_WHAT}{_RUN} at night{_ZONE}"),
    ("runs_at_night", rf"no {_WHAT} (?:may|should|must) run at night{_ZONE}"),
    ("runs_on_weekends", rf"{_ASK} {_WHAT}{_RUN} (?:on|at) (?:the )?weekends?{_ZONE}"),
    (
        "runs_on_weekends",
        rf"no {_WHAT} (?:may|should|must) run (?:on|at) (?:the )?weekends?{_ZONE}",
    ),
)
_TAGGED_RULES: Final = (
    (
        "missing_tag",
        rf"{_ASK} {_WHAT} (?:without|with no|missing)(?: an?| the)? (?P<tag>[\w.:-]+) tag",
    ),
    ("expired_tag", rf"{_ASK} {_WHAT} whose (?P<tag>[\w.:-]+) date (?:has passed|is over)"),
    ("expired_tag", rf"{_ASK} expired {_WHAT}"),
)
_AWAY: Final = (
    rf"{_ASK} {_WHAT}(?: running)? outside(?: of)? "
    r"(?P<regions>[a-z]{2}(?:-[a-z]+)+-\d(?:(?:, | and | or )[a-z]{2}(?:-[a-z]+)+-\d)*)"
)
_LIMIT: Final = (
    rf"{_ASK} non-?production servers{_RUN}? (?:for )?(?:longer|more) than "
    r"(?P<hours>\d+(?:\.\d+)?) hours"
)
_KIND_OF: Final = {
    "servers": "aws.ec2",
    "instances": "aws.ec2",
    "databases": "aws.rds",
    "disks": "aws.ebs",
    "volumes": "aws.ebs",
}


def _time_tag_region(text: str) -> RuleReading | None:
    said = " ".join(text.split()).rstrip(".!")

    def fits(pattern: str) -> re.Match[str] | None:
        return re.fullmatch(pattern, said, re.IGNORECASE)

    if match := fits(_LIMIT):
        params = {"hours": float(match["hours"]), "non_production": True}
        return RuleReading("rule", template="max_hours", params=params)
    for template, pattern in _TIMED:
        if not (match := fits(pattern)):
            continue
        if _KIND_OF[match["kind"].lower()] != "aws.ec2":
            return _question("Night and weekend rules are for servers only.")
        example = "'flag servers running at night in Europe/Berlin'"
        if not match["zone"]:
            return _question(f"Which time zone? Write for example {example}.")
        try:
            ZoneInfo(match["zone"])
        except (KeyError, ValueError, OSError):
            return _question(f"I do not know this time zone. Write for example {example}.")
        params = {"timezone": match["zone"]}
        if match["live"]:
            params["non_production"] = True
        return RuleReading("rule", template=template, params=params)
    for template, pattern in _TAGGED_RULES:
        if not (match := fits(pattern)) or match["live"]:
            continue
        written = match.groupdict().get("tag") or "ExpiresOn"
        tag = next((t for t in SNAPSHOT_TAGS if t.lower() == written.lower()), "")
        if not tag:
            return _question(f"A scan keeps only these tags: {', '.join(SNAPSHOT_TAGS)}.")
        params = {"resource": _KIND_OF[match["kind"].lower()], "tag": tag}
        return RuleReading("rule", template=template, params=params)
    if (match := fits(_AWAY)) and not match["live"]:
        regions = sorted(set(re.split(r", | and | or ", match["regions"].lower())))
        params = {"resource": _KIND_OF[match["kind"].lower()], "regions": regions}
        return RuleReading("rule", template="outside_regions", params=params)
    return None


def _read_plain(text: str, snapshot: dict[str, Any] | None) -> RuleReading:
    """A sentence that names no cloud."""
    if not isinstance(text, str) or len(text.strip()) < 8:
        return _question("Write the kind of resource and what must be true for it.")
    if len(text) > MAX_RULE_CHARS:
        return _question(f"Write the rule in at most {MAX_RULE_CHARS} characters.")
    exact = _time_tag_region(text)
    if exact is not None:
        return exact
    name_rule, low = _name_rule(text, _normal(text))
    if name_rule is not None and name_rule.status != "rule":
        return name_rule
    if name_rule is None:
        if _LOOKS_LIKE_QUESTION.search(low):
            return _question(
                "This looks like a question. Write a rule: 'no server may run over 6 hours'."
            )
        low, ids, kind, problem = _find_named(low, snapshot)
        if problem is not None:
            return problem
    else:
        ids, kind = [], ""

    for pattern, why in _CANNOT_SEE:
        if re.search(pattern, low):
            return RuleReading("refused", why)
    if re.search(r"\bnot (?:every|all|any|each)\b|\bnot (?:have|has|need)\b", low):
        return _question("Is this a rule or a permission? Write what must be true.")
    if _EXCEPTIONS.search(low):
        return _question(
            "Exceptions and times of the day cannot be checked yet. Write the rule without them."
        )
    if re.search(r"\b(?:not|never) (?:flag|report|alert|warn|find|notify|tell|show|list)\b", low):
        return _question("Write what the rule should find, not what it should leave out.")

    if name_rule is not None:
        found = [name_rule]
    else:
        candidates = [
            _runtime(low, snapshot),
            _instance_type(low),
            _unattached(low),
            _open_port(low),
        ]
        found = [c for c in candidates if c is not None] + _settings(low)
    asked = next((c for c in found if c.status == "question"), None)
    if len(found) > 1:
        return _question("This is more than one rule. Write one sentence for each.")

    left = _TYPE.sub(" ", _DURATION.sub(" ", low))
    left = re.sub(r"\bports? \d{1,5}\b", " ", left)
    if asked is not None and asked.options:
        left = _VAGUE_TIME.sub(" ", left)
    words = re.findall(r"[^\s,;:\"'()]+", left)
    strange = [w for w in dict.fromkeys(words) if w.strip("-./") and w not in _KNOWN]
    if strange:
        return _question(
            f"I did not understand: {', '.join(strange[:5])}. Write the rule without it."
        )
    if asked is not None:
        return asked
    if not found:
        return _question(
            "I can check: running time, server types, server names, open ports, unattached disks, "
            "encryption, public databases and buckets, backups and deletion protection."
        )
    rule = found[0]
    extra = [
        subject
        for subject, pattern in _SUBJECT_WORDS.items()
        if subject not in _MAY_MENTION[rule.template] and _has(pattern, left)
    ]
    timed = ("gpu_max_hours", "max_hours", "rds_min_backup_days")
    if _DURATION.search(low) and rule.template not in timed:
        return _question("A scan does not say since when. Write the rule without a time.")
    if extra:
        return _question(f"The rule also talks about: {', '.join(extra)}. Write one thing only.")
    params = dict(rule.params)
    try:
        policy = build_from_template(rule.template, params).policy
    except ValueError as exc:
        return _question(f"A value in this rule cannot be right: {exc}.")
    if ids:
        if policy is None or policy["resource"] != kind:
            return _question(f"This rule does not fit a {_SUBJECT[kind]}.")
        params["only_ids"] = ids
    return RuleReading("rule", template=rule.template, params=params)


# --- Which clouds a sentence is about (second day, E-05) -------------------------------------

_ONE_CLOUD: Final = (
    r"(?:microsoft azure|azure|google cloud platform|google cloud|google|gcp|"
    r"amazon web services|amazon|aws)"
)
_EVERY_CLOUD: Final = re.compile(
    r"(?<![\w-])(?:(?:in|on|for|of) )?(?:all(?: three| the)?|every|any|each) clouds?(?![\w-])",
    re.IGNORECASE,
)
_CLOUDS_SAID: Final = re.compile(
    rf"(?<![\w-])(?:(?:in|on|at|for|of|to|from) )?(?:the )?"
    rf"(?P<names>{_ONE_CLOUD}(?:(?: ?, ?| and | or ){_ONE_CLOUD})*)(?![\w-])(?: cloud\b)?",
    re.IGNORECASE,
)
_LEFT_OUT: Final = re.compile(
    r"\b(?:not|except|but|outside|than|besides|excluding|unless|apart from)(?: for)?\s*$",
    re.IGNORECASE,
)
# Words that Azure and Google Cloud use for the same things, read only when a cloud is named.
_THEIR_WORDS: Final = (
    (r"(?:cloud )?storage accounts?|cloud storage buckets?|blob storage", "buckets"),
    (r"virtual machines?|vm instances?", "servers"),
    (r"cloud sql instances?|sql servers?", "databases"),
    (r"managed disks?|persistent disks?", "disks"),
)
_BARE: Final = re.compile(
    r"(?:(?:flag|report|find|list|show) )?(?P<what>(?:non-?production )?(?:servers|instances))"
    r" (?P<when>at night|(?:on|at) (?:the )?weekends?)(?P<zone> in \S+)?",
    re.IGNORECASE,
)
# Region rules for the regions of Azure and Google Cloud.
_THEIR_REGION: Final = (
    r"(?:[a-z]+-[a-z]+\d+|(?:southeast|east)asia|(?:north|south|west)centralus|westcentralus|"
    r"(?:west|east|north|south|central)(?:us|europe|asia|india)\d?|"
    r"(?:uk|japan|korea|france|germany|sweden|norway|switzerland|australia|brazil|canada|uae|"
    r"poland|italy|spain|qatar|israel|mexico|austria|belgium|chile|indonesia|malaysia|denmark)"
    r"(?:south|north|east|west|central|southeast|westcentral|northeast)\d?)"
)
_ANY_REGION: Final = rf"(?:[a-z]{{2}}(?:-[a-z]+)+-\d|{_THEIR_REGION})"
_AWAY_ANY: Final = (
    rf"{_ASK} {_WHAT}(?: running)? outside(?: of)? "
    rf"(?P<regions>{_ANY_REGION}(?:(?:, | and | or ){_ANY_REGION})*)"
)
# Kinds of rule that can be judged for Azure and Google Cloud too.
_JUDGED_ELSEWHERE: Final = frozenset(
    [
        "no_open_port",
        "s3_block_public",
        "no_public_rds",
        "max_hours",
        "gpu_max_hours",
        "runs_at_night",
        "runs_on_weekends",
        "missing_tag",
        "expired_tag",
        "outside_regions",
        "name_matches_pattern",
    ]
)


def _cloud_question(message: str) -> RuleReading:
    return RuleReading("question", message, about_cloud=True)


def _cloud_of_name(name: str) -> str:
    low = name.lower()
    return "azure" if "azure" in low else "gcp" if low.startswith(("google", "gcp")) else "aws"


def clouds_named(text: str) -> tuple[list[str] | None, str, str]:
    """(the clouds a sentence names or None, the sentence without them, a question or "")."""
    rest = _EVERY_CLOUD.sub(" ", text)
    every = rest != text
    named: set[str] = set()
    for match in list(_CLOUDS_SAID.finditer(rest))[::-1]:
        before = rest[: match.start()]
        if before.rstrip().lower().endswith((" with", '"', "'")):
            continue  # the part of a name that servers must start with
        if _LEFT_OUT.search(before):
            return None, text, "Write which clouds the rule counts for, not which it leaves out."
        for name in re.findall(_ONE_CLOUD, match["names"], re.IGNORECASE):
            named.add(_cloud_of_name(name))
        rest = f"{before} {rest[match.end():]}"
    if every:
        named = set(CLOUDS)
    return (sorted(named) if named else None), " ".join(rest.split()), ""


def _region_rule(text: str) -> RuleReading | None:
    """A region rule whose regions are written like those of Azure or Google Cloud."""
    said = " ".join(text.split()).rstrip(".!")
    match = re.fullmatch(_AWAY_ANY, said, re.IGNORECASE)
    if not match or match["live"]:
        return None
    regions = sorted(set(re.split(r", | and | or ", match["regions"].lower())))
    params = {"resource": _KIND_OF[match["kind"].lower()], "regions": regions}
    return RuleReading("rule", template="outside_regions", params=params)


def read_rule(text: str, *, snapshot: dict[str, Any] | None = None) -> RuleReading:
    """Turn one sentence into a template with its values, a question or a refusal."""
    if not isinstance(text, str) or len(text) > MAX_RULE_CHARS:
        return _read_plain(text, snapshot)
    clouds, rest, problem = clouds_named(text)
    if problem:
        return _cloud_question(problem)
    if clouds is None:
        away = _region_rule(text)
        reading = away or _read_plain(text, snapshot)
        if reading.status == "rule" and reading.template == "outside_regions":
            return _unnamed_regions(reading)
        return reading
    for words, ours in _THEIR_WORDS:
        rest = re.sub(rf"\b(?:{words})\b", ours, rest, flags=re.IGNORECASE)
    rest = rest.rstrip(".! ")
    if bare := _BARE.fullmatch(rest):
        rest = f"flag {bare['what']} running {bare['when']}{bare['zone'] or ''}"
    reading = _region_rule(rest) or _read_plain(rest, snapshot)
    return _for_clouds(reading, clouds)


def _unnamed_regions(reading: RuleReading) -> RuleReading:
    """Regions of AWS are read as before. Others: which cloud is meant decides, so it is asked."""
    regions = reading.params["regions"]
    theirs = {r: region_clouds(r) for r in regions if "aws" not in region_clouds(r)}
    if not theirs:
        return reading
    region, clouds = sorted(theirs.items())[0]
    names = " or ".join(NAMES[c] for c in clouds)
    return _cloud_question(
        f"{region} is written like a region of {names}. Which cloud do you mean? "
        f"Write for example 'flag servers in {NAMES[clouds[0]]} outside {region}'."
    )


def _for_clouds(reading: RuleReading, clouds: list[str]) -> RuleReading:
    said = " and ".join(NAMES[c] for c in clouds)
    if reading.status == "refused":
        return reading
    params = {} if set(clouds) == set(CLOUDS) else {"clouds": clouds}
    if reading.status == "question":
        options = tuple(
            {**o, "params": {**o["params"], **params}} if "params" in o else o
            for o in reading.options
        )
        return RuleReading(
            "question", f"{reading.message} (for {said})", options=options, about_cloud=True
        )
    others = [c for c in clouds if c != "aws"]
    if others and reading.template not in _JUDGED_ELSEWHERE:
        names = " and ".join(NAMES[c] for c in others)
        return _cloud_question(f"This cannot be checked for {names} yet. Write it for AWS only.")
    if reading.template == "outside_regions":
        regions = reading.params["regions"]
        unknown = [c for c in clouds if not any(c in region_clouds(r) for r in regions)]
        strange = [r for r in regions if not set(region_clouds(r)) & set(clouds)]
        if unknown or strange:
            what = ", ".join(strange) or "none of these"
            return _cloud_question(f"{what} is not written like a region of {said}.")
    return RuleReading("rule", template=reading.template, params={**reading.params, **params})
