"""Strict Pydantic v2 request/response schemas and Terraform bundle validator."""

from __future__ import annotations

import re
import unicodedata
from typing import Any, Final, Literal

from core.domain.redaction import Redactor
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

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
# One part of a file path: plain letters, digits, "_", "-", "." and spaces inside the name.
_NAME_PART_RE: Final = re.compile(r"[A-Za-z0-9_-](?:[A-Za-z0-9_. -]{0,98}[A-Za-z0-9_-])?")
_JOINERS: Final = ("\u200c", "\u200d")
_ACCOUNT_RE: Final = re.compile(r"(?<![0-9A-Za-z])\d{12}(?![0-9A-Za-z])")
_EMAIL_RE: Final = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


def has_nul(value: Any) -> bool:
    """PostgreSQL cannot store the NUL character."""
    if isinstance(value, str):
        return "\0" in value
    if isinstance(value, dict):
        return any(has_nul(k) or has_nul(v) for k, v in value.items())
    if isinstance(value, list):
        return any(has_nul(v) for v in value)
    return False


def redact_and_scrub(value: Any) -> Any:
    """Redact secrets, AWS account numbers, email addresses and local paths."""
    redacted = Redactor().redact(value).payload
    if isinstance(redacted, str):
        text = _LOCAL_PATH_RE.sub("<path>", redacted)
        return _EMAIL_RE.sub("<email>", _ACCOUNT_RE.sub("<account>", text))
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
        parts = name.split("/")
        if len(name) > 200 or not name.endswith(".tf"):
            raise ValueError(f"file name in {label} must be short and end in .tf")
        if not all(_NAME_PART_RE.fullmatch(p) for p in parts):
            raise ValueError(f"file name not allowed in {label}")
        for part in parts:
            stem = part.split(".", 1)[0].rstrip().upper()
            if stem in _WINDOWS_RESERVED:
                raise ValueError(f"reserved Windows name in {label}")
        low = name.lower()
        if low in seen_lower:
            raise ValueError(f"two names in {label} differ only in upper and lower case")
        seen_lower.add(low)
        total += len(content.encode("utf-8"))
        if total > MAX_JOB_TOTAL_BYTES:
            raise ValueError(f"{label} exceeds {MAX_JOB_TOTAL_BYTES} bytes")
    folders = {low.rsplit("/", i)[0] for low in seen_lower for i in range(1, low.count("/") + 1)}
    if folders & seen_lower:
        raise ValueError(f"a name in {label} is used for a file and for a folder")
    return files


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    @model_validator(mode="before")
    @classmethod
    def _no_nul(cls, data: Any) -> Any:
        if has_nul(data):
            raise ValueError("NUL characters are not allowed")
        return data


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
    role: Literal["owner", "approver", "viewer", "analyst", "engineer", "auditor"]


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


class SnapshotFindingInput(StrictModel):
    resource_key: str = Field(min_length=1, max_length=900)  # ids of Azure are long
    rule: str = Field(min_length=1, max_length=120)
    cause: str = Field(min_length=1, max_length=500)
    severity: Literal["Critical", "High", "Medium", "Low"]
    required_reads: list[str] = Field(min_length=1, max_length=20)
    internet_reachable: bool | None = None
    reaches_db: bool | None = None
    sensitive_data: bool | None = None


class UploadSnapshotRequest(StrictModel):
    schema_: Literal["cloudspartanx-snapshot-1"] = Field(alias="schema")
    cloud: Literal["aws", "azure", "gcp"] = "aws"  # a snapshot from before Azure names none
    captured_at: str
    account_hash: str = Field(min_length=16, max_length=128)
    account_last4: str = Field(min_length=4, max_length=4)
    region: str = Field(min_length=1, max_length=64)
    coverage: dict[str, Literal["complete", "partial", "failed", "not_asked", "off"]]
    resources: list[dict[str, Any]] = Field(default_factory=list, max_length=20_000)
    not_checked: list[str] = Field(default_factory=list)
    findings: list[SnapshotFindingInput] = Field(default_factory=list, max_length=20_000)
    tags_kept: list[str] | None = Field(default=None, max_length=50)


class ReadGuardRuleRequest(StrictModel):
    words: str = Field(min_length=1, max_length=300)


class SaveGuardRuleRequest(StrictModel):
    """Only words: the program reads them. With template and params: a choice the user made."""

    words: str = Field(min_length=1, max_length=300)
    template: str | None = Field(default=None, max_length=64)
    params: dict[str, Any] | None = None
    severity: Literal["Critical", "High", "Medium", "Low"] = "Medium"


class SwitchGuardRuleRequest(StrictModel):
    policy_hash: str = Field(min_length=64, max_length=64)


class SuppressFindingRequest(StrictModel):
    reason: str = Field(min_length=1, max_length=500)
    expires_at: str


_HASH: Final = r"^[0-9a-f]{64}$"


class VerifyFixRequest(StrictModel):
    before_hash: str = Field(pattern=_HASH)
    after_hash: str = Field(pattern=_HASH)
    other_hash: str = Field(default="", pattern=r"^([0-9a-f]{64})?$")


class RegisterFixRequest(VerifyFixRequest):
    job_id: str
    resource: str = Field(pattern=r"^[A-Za-z0-9_.\[\]\"/:-]{1,300}$")
    change_kind: str = Field(pattern=r"^[a-z0-9_]{1,64}$")
    pr_url: str = Field(
        default="",
        max_length=300,
        pattern=r"^(https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/pull/[0-9]+)?$",
    )
    finding_id: str | None = None
    account_hash: str | None = Field(default=None, max_length=128)
    environment: str | None = Field(
        default=None, pattern=r"^(development|test|staging|production)$"
    )


_Role = Literal["owner", "approver", "viewer", "analyst", "engineer", "auditor"]
_Environment = Literal["development", "test", "staging", "production"]


class NameRequest(StrictModel):
    """The name of an organisation or a team: something a person can read."""

    name: str = Field(min_length=1, max_length=120)

    @field_validator("name")
    @classmethod
    def _readable(cls, value: str) -> str:
        # Control and direction characters hide or turn text. The two joiners are part of words.
        hidden = [c for c in value if unicodedata.category(c).startswith("C") and c not in _JOINERS]
        if hidden or not any(unicodedata.category(c)[0] in "LNPS" for c in value):
            raise ValueError("Write a name that can be read, without hidden characters.")
        return value


class UserRequest(StrictModel):
    user_id: str = Field(min_length=1, max_length=40)


class TeamRoleRequest(StrictModel):
    role: _Role


class TeamGroupsRequest(StrictModel):
    provider: str = Field(pattern=r"^[a-z][a-z0-9-]{1,30}$")
    groups: list[str] = Field(max_length=20)

    @field_validator("groups")
    @classmethod
    def _names(cls, v: list[str]) -> list[str]:
        if not all(0 < len(name) <= 200 for name in v):
            raise ValueError("a group name has 1 to 200 characters")
        return v


class InviteRequest(StrictModel):
    role: _Role


class AcceptInvitationRequest(StrictModel):
    code: str = Field(min_length=1, max_length=120)


class AutomationTokenRequest(StrictModel):
    name: str = Field(min_length=1, max_length=120)
    days: int = Field(default=30, ge=1, le=TOKEN_MAX_DAYS)


class EnvironmentRequest(StrictModel):
    environment: _Environment


class ApprovalRuleRequest(StrictModel):
    approvals: int = Field(default=1, ge=1, le=3)
    roles: list[Literal["owner", "approver"]] = Field(
        default_factory=lambda: ["owner", "approver"], min_length=1, max_length=2
    )
    frozen: list[dict[str, Any]] = Field(default_factory=list, max_length=20)
    fresh_scan: bool = False


class AutoApprovalRequest(StrictModel):
    enabled: bool
    kinds: list[Literal["tags", "description"]] = Field(min_length=1, max_length=2)
    daily_limit: int = Field(ge=1, le=100)


class EmergencySettingRequest(StrictModel):
    enabled: bool


class CommentFixRequest(StrictModel):
    version_hash: str = Field(pattern=_HASH)
    comment: str = Field(min_length=1, max_length=500)


class PassFixRequest(CommentFixRequest):
    user_id: str = Field(min_length=1, max_length=40)


class EmergencyFixRequest(StrictModel):
    version_hash: str = Field(pattern=_HASH)
    reason: str = Field(min_length=1, max_length=500)


_News = Literal[
    "problem.new",
    "problem.solved",
    "problem.returned",
    "finding.serious",
    "guard_rule.broken",
    "drift.found",
    "fix.waiting",
    "fix.approved",
    "fix.rejected",
    "fix.emergency",
    "audit",
]
_Severity = Literal["Critical", "High", "Medium", "Low"]


class ConnectionRequest(StrictModel):
    kind: Literal[
        "slack", "jira", "github_issues", "webhook", "siem", "github_events", "findings_import"
    ]
    name: str = Field(min_length=1, max_length=120)
    settings: dict[str, Any] = Field(default_factory=dict)
    news: list[_News] = Field(default_factory=list, max_length=20)  # empty: all of them
    min_severity: _Severity | None = None
    environments: list[_Environment] = Field(default_factory=list, max_length=4)
    send_names: bool = False


class ConnectionChange(StrictModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    settings: dict[str, Any] | None = None
    news: list[_News] | None = Field(default=None, max_length=20)
    min_severity: _Severity | None = None
    environments: list[_Environment] | None = Field(default=None, max_length=4)
    send_names: bool | None = None


class ImportRequest(StrictModel):
    document: dict[str, Any]
    complete: bool = False  # True: what this file no longer holds is solved


class DecideFixRequest(StrictModel):
    version_hash: str = Field(pattern=_HASH)
    decision: Literal["approved", "rejected"]
    reason: str = Field(min_length=1, max_length=500)


class AiLimitsRequest(StrictModel):
    task: str = Field(min_length=1, max_length=40)  # "*" means the whole project
    requests_per_day: int | None = Field(default=None, ge=0, le=1_000_000)
    tokens_per_day: int | None = Field(default=None, ge=0, le=1_000_000_000)
    usd_per_day: str | None = Field(default=None, pattern=r"^[0-9]{1,7}(\.[0-9]{1,4})?$")


class AiSwitchRequest(StrictModel):
    task: str = Field(min_length=1, max_length=40)  # "*" means every task
    on: bool


class AiTaskRequest(StrictModel):
    finding_id: str | None = Field(default=None, max_length=40)
    resource: str | None = Field(default=None, max_length=256)
    rule_id: str | None = Field(default=None, max_length=40)
    day: str | None = Field(default=None, max_length=10)
    month: str | None = Field(default=None, max_length=7)
    compare: str | None = Field(default=None, max_length=7)
    timezone: str = Field(default="UTC", max_length=64)


class ChatRequest(StrictModel):
    question: str = Field(min_length=1, max_length=500)
    talk_id: str | None = Field(default=None, max_length=40)
    timezone: str = Field(default="UTC", max_length=64)


class ArchitectRequest(StrictModel):
    request: str | None = Field(default=None, max_length=500)
    kind: str | None = Field(default=None, max_length=20)
    needs_db: bool | None = None
    ha: bool | None = None
    budget_usd: str | None = Field(default=None, pattern=r"^\d{1,9}(\.\d{1,2})?$")
    region: str | None = Field(default=None, pattern=r"^[a-z]{2}-[a-z]+-\d$")
    users: int | None = Field(default=None, ge=0, le=1_000_000_000)


class MoneySettingsRequest(StrictModel):
    budget_usd: str | None = Field(default=None, pattern=r"^\d{1,9}(\.\d{1,2})?$")
    timezone: str = Field(default="UTC", min_length=1, max_length=64)


class ReadMessagesRequest(StrictModel):
    ids: list[str] = Field(min_length=1, max_length=600)
    read: bool = True


class TilesRequest(StrictModel):
    tiles: list[str] = Field(max_length=20)


class NoteTextRequest(StrictModel):
    text: str = Field(min_length=1, max_length=2000)


class NoteRequest(NoteTextRequest):
    kind: Literal["finding", "resource", "fix"]
    subject: str = Field(min_length=1, max_length=600)


class ReportPlanRequest(StrictModel):
    every: Literal["weekly", "monthly"]
    timezone: str = Field(default="UTC", min_length=1, max_length=64)


class IncidentStateRequest(StrictModel):
    state: Literal["open", "contained", "solved", "reviewed"]
    result: str = Field(default="", max_length=2000)
    note: str = Field(default="", max_length=500)


class IncidentActionRequest(StrictModel):
    action: Literal[
        "end_tokens",
        "pause_connection",
        "resume_connection",
        "ai_off",
        "ai_on",
        "stop_approvals",
        "allow_approvals",
    ]
    target: str = Field(default="", max_length=40)
    confirm: str = Field(default="", max_length=40)


class RetentionRequest(StrictModel):
    days: dict[
        Literal["snapshots", "runs", "jobs", "chat", "ai", "messages", "audit"],
        int | None,
    ]


class RetentionRunRequest(StrictModel):
    trial: bool = True


class DeleteOrganisationRequest(StrictModel):
    name: str = Field(min_length=1, max_length=120)
