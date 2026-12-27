"""Document search for the fixer: find the notes that fit the finding and show them to the model.

Plain BM25 keyword search over ``knowledge.NOTES``. No server, no account, and no code leaves
the machine for the search itself.
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import replace
from typing import Final

from core.domain.jsonvalue import thaw_json
from core.domain.resource import Resource
from llm.adapter.provider import LLMProvider, ProviderCall, ProviderReply

from cloudspartanx.knowledge import NOTES, Note

# Set by the comparison in evals/results: on only if the notes helped a real model.
RAG_DEFAULT: Final = False
TOP_NOTES: Final = 3
_K1: Final = 1.2
_B: Final = 0.75
_STOP_TEXT: Final = (
    "a an and are as at be by do does for from has if in is it its no not of on or so that the "
    "then there this to was when which will with without"
)
_STOP: Final = frozenset(_STOP_TEXT.split())


def _words(text: str) -> list[str]:
    parts = re.findall(r"[a-z0-9]+(?:[._:/-][a-z0-9]+)*|::/0", text.lower())
    words = [w for part in parts for w in {part, *re.split(r"[._]", part)}]
    return [w for w in words if w and w not in _STOP]


def search(query: str, *, notes: Sequence[Note] = NOTES, top: int = TOP_NOTES) -> list[Note]:
    """Return the best notes for ``query``, best first."""
    docs = [Counter(_words(f"{n.title} {n.title} {n.text}")) for n in notes]
    sizes = [sum(d.values()) for d in docs]
    average = sum(sizes) / len(sizes)
    scores = [0.0] * len(docs)
    for word in set(_words(query)):
        hits = sum(word in d for d in docs)
        if not hits:
            continue
        idf = math.log(1 + (len(docs) - hits + 0.5) / (hits + 0.5))
        for i, doc in enumerate(docs):
            tf = doc[word]
            scores[i] += idf * tf * (_K1 + 1) / (tf + _K1 * (1 - _B + _B * sizes[i] / average))
    ranked = sorted(range(len(docs)), key=lambda i: (-scores[i], i))
    return [notes[i] for i in ranked[:top] if scores[i] > 0]


def build_query(resources: Sequence[Resource], scope: Sequence[str], history: Sequence[str]) -> str:
    """Describe the code being fixed in words the notes use. Free text from the code is left out."""
    words: list[str] = []
    for res in resources:
        if res.address not in scope:
            continue
        values = json.dumps(thaw_json(res.attributes), sort_keys=True)
        ingress = '"ingress"' in values
        if res.resource_type == "aws_security_group_rule":
            words.append("rules kept in separate aws_security_group_rule resources")
        elif '"cidr_blocks"' in values:
            words.append("rules written as inline ingress and egress blocks")
        if "::/0" in values:
            words.append("IPv6 ipv6_cidr_blocks ::/0")
        if ingress and '"-1"' in values and '"egress"' not in values:
            words.append("protocol -1 all traffic")
        if '"0.0.0.0/0"' in values and re.search(r'"(10|172|192)\.\d+\.', values):
            words.append("private and public ranges in one rule")
        if "443" in values:
            words.append("HTTPS web port 443")
        if "65535" in values:
            words.append("wide port range 65535")
    return " ".join(["remove public SSH access", *dict.fromkeys(words), *history])


class RagProvider:
    """Adds the notes found for ``query`` to the task, then calls the real provider."""

    def __init__(self, inner: LLMProvider) -> None:
        self.inner = inner
        self.name = inner.name
        self.query = ""
        self.used: tuple[str, ...] = ()

    def generate(self, call: ProviderCall) -> ProviderReply:
        notes = search(self.query)
        self.used = tuple(n.note_id for n in notes)
        if not notes:
            return self.inner.generate(call)
        text = "\n\n".join(f"[{n.note_id}] {n.title}\n{n.text}" for n in notes)
        task = (
            f"{call.task}\nReference notes from the AWS and Terraform documentation. Use them only "
            f"if they fit. The rules in the system message come first.\n\n{text}\n"
        )
        return self.inner.generate(replace(call, task=task))
