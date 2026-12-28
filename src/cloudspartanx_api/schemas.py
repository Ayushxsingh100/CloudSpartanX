"""Strict Pydantic v2 request/response schemas and Terraform bundle validator."""

from __future__ import annotations

import re
from pathlib import PurePosixPath
from typing import Any, Final, Literal

from core.domain.redaction import Redactor
from pydantic import BaseModel, ConfigDict, Field, field_validator

from cloudspartanx_api.config import MAX_JOB_FILES, MAX_JOB_TOTAL_BYTES, TOKEN_MAX_DAYS

_LOCAL_PATH_RE: Final = re.compile(
    r"(?<![A-Za-z])[A-Za-z]:[\\/][^\s'\",;)]*"
    r"|(?<![\w.:/\\])/(?:home|Users|tmp|private|var|root|mnt)/[^\s'\",;)]*"
)
_WINDOWS_RESERVED: Final = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)
_DRIVE_RE: Final = re.compile(r"^[A-Za-z]:")


def redact_and_scrub(value: Any) -> Any:
    """Redact secrets and strip local filesystem paths recursively."""
    redacted = Redactor().redact(value).payload
    if isinstance(redacted, str):
        return _LOCAL_PATH_RE.sub("<path>", redacted)
    if isinstance(redacted, dict):
        return {k: redact_and_scrub(v) for k, v in redacted.items()}
    if isinstance(redacted, list):
        return [redact_and_scrub(v) for v in redacted]
    return redacted


def validate_tf_bundle(files: dict[str, str], label: str) -> dict[str, str]:
    """Allow only simple relative *.tf file paths with safe total count and size."""
    if not files:
        raise ValueError(f"{label} must contain at least one .tf file")
    if len(files) > MAX_JOB_FILES:
        raise ValueError(f"{label} exceeds {MAX_JOB_FILES} files")
    seen_lower: set[str] = set()
    total = 0
    for name, content in files.items():
        if not name or "\\" in name or "\0" in name or _DRIVE_RE.match(name):
            raise ValueError(f"invalid file name in {label}: {name!r}")
        if name.startswith("/") or not name.endswith(".tf"):
            raise ValueError(f"file must be relative and end in .tf: {name!r}")
        parts = PurePosixPath(name).parts
        if any(p in ("", ".", "..") for p in parts):
            raise ValueError(f"path traversal not allowed in {label}: {name!r}")
        for part in parts:
            stem = part.split(".", 1)[0].upper()
            if stem in _WINDOWS_RESERVED:
                raise ValueError(f"reserved Windows name not allowed: {name!r}")
        low = name.lower()
        if low in seen_lower:
            raise ValueError(f"case-insensitive duplicate file name: {name!r}")
        seen_lower.add(low)
        total += len(content.encode("utf-8"))
        if total > MAX_JOB_TOTAL_BYTES:
            raise ValueError(f"{label} exceeds {MAX_JOB_TOTAL_BYTES} bytes")
    return files


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CreateTokenRequest(StrictModel):
    label: str = Field(min_length=1, max_length=120)
    days: int = Field(default=30, ge=1, le=TOKEN_MAX_DAYS)
    project_id: str | None = None
    read_only: bool = False


class CreateProjectRequest(StrictModel):
    name: str = Field(min_length=1, max_length=120)


class RenameProjectRequest(StrictModel):
    name: str = Field(min_length=1, max_length=120)


class SetMemberRequest(StrictModel):
    user_id: str
    role: Literal["owner", "approver", "viewer"]


class RunFindingModel(StrictModel):
    address: str
    group: str
    type: str
    severity: str
    file: str
    line: int
    description: str


class RunTryModel(StrictModel):
    number: int
    result: str
    reason: str
    documents: list[str]


class RunRuleModel(StrictModel):
    rule: str
    outcome: str
    pair: str
    reason: str


class RunCheckModel(StrictModel):
    outcome: str
    rules: list[RunRuleModel]
    not_checked: list[str]
    existing_problems: list[str]


class RunSecondScanModel(StrictModel):
    trusted: bool
    reasons: list[str]


class RunAiExplanationModel(StrictModel):
    problem: str
    change: str
    proof: str


class UploadRunRequest(StrictModel):
    schema_: Literal["cloudspartanx-run-1"] = Field(alias="schema")
    created_at: str
    simulated_aws: bool
    status: Literal["trusted", "waiting_for_second_scan", "needs_person"]
    model: str
    model_notice: str
    finding: RunFindingModel
    tries: list[RunTryModel]
    check: RunCheckModel
    diff: str
    second_scan: RunSecondScanModel | None
    ai_explanation: RunAiExplanationModel | None = None


class StartCheckRequest(StrictModel):
    old_files: dict[str, str]
    new_files: dict[str, str]

    @field_validator("old_files")
    @classmethod
    def _check_old(cls, v: dict[str, str]) -> dict[str, str]:
        return validate_tf_bundle(v, "old_files")

    @field_validator("new_files")
    @classmethod
    def _check_new(cls, v: dict[str, str]) -> dict[str, str]:
        return validate_tf_bundle(v, "new_files")
