"""What a Terraform change changes, for the page of a fix. No file and no text of code is kept.

A value is shown only for an attribute that a rule judges. For every other attribute only its name
is kept, because nobody knows what may be in it.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from core.terraform_model.normalization import normalize_directory

from cloudspartanx.checker import _NOW, _allowed_attrs_for

MOST: Final = 200
NOT_KEPT: Final = "(value not kept)"
_SECRET_WORDS: Final = ("password", "secret", "token", "user_data", "private_key", "access_key")


def _resources(folder: Path) -> dict[str, Any] | None:
    found = normalize_directory(folder, now=_NOW).resources
    return None if found is None else {r.address: r for r in found}


def _value(attributes: Mapping[str, Any], name: str, shown: bool) -> str | None:
    if name not in attributes:
        return None
    if not shown or any(word in name.lower() for word in _SECRET_WORDS):
        return NOT_KEPT
    return json.dumps(attributes[name], sort_keys=True, default=str)[:200]


def exact_changes(old_dir: Path, new_dir: Path) -> list[dict[str, Any]] | None:
    """One line for each changed attribute. None: the code could not be read, so not known."""
    try:
        old, new = _resources(old_dir), _resources(new_dir)
    except Exception:  # an unreadable code is "not known", never "nothing changed"
        return None
    if old is None or new is None:
        return None
    out: list[dict[str, Any]] = []
    for address in sorted(set(old) | set(new)):
        before = dict(old[address].attributes) if address in old else {}
        after = dict(new[address].attributes) if address in new else {}
        kind = address.split(".")[-2] if "." in address else address
        judged = _allowed_attrs_for(kind)
        for name in sorted(set(before) | set(after)):
            if name in before and name in after and before[name] == after[name]:
                continue
            shown = name in judged
            out.append(
                {
                    "address": address,
                    "attribute": name,
                    "before": _value(before, name, shown),
                    "after": _value(after, name, shown),
                }
            )
    return out[:MOST]
