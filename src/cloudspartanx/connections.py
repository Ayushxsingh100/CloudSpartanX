"""Multi-account AWS connection settings, safe role assumption, and CloudFormation template.

Reads local ``connections.toml`` (ignored by Git) using ``tomllib``. Refuses any file
containing inline access keys or external IDs, refuses duplicate enabled accounts, and
checks ``sts:GetCallerIdentity`` after assuming a role.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import boto3
from botocore.config import Config

from cloudspartanx.aws_session import (
    READ_ONLY_IAM_ACTIONS,
    error_code,
    install_read_only_guard,
)
from cloudspartanx.connection_probes import probe_reads
from cloudspartanx.fake_aws import is_moto_active

_ACCOUNT_ID_RE: Final = re.compile(r"^\d{12}$")
_ROLE_ARN_RE: Final = re.compile(r"^arn:aws[\w-]*:iam::(\d{12}):role/[\w+=,.@/-]+$")
_ENV_NAME_RE: Final = re.compile(r"^[A-Z][A-Z0-9_]{1,127}$")
_NAME_RE: Final = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")

_FORBIDDEN_KEYS: Final[frozenset[str]] = frozenset(
    {
        "aws_access_key_id",
        "access_key",
        "access_key_id",
        "aws_secret_access_key",
        "secret_access_key",
        "secret_key",
        "aws_session_token",
        "session_token",
        "external_id",
        "token",
        "password",
        "key_file",
        "keyfile",
        "credentials",
        "credentials_file",
        "client_secret",
        "client_certificate",
        "private_key",
        "refresh_token",
    }
)
# What names the account of a cloud other than AWS.
_ACCOUNT_OF: Final = {"azure": "subscription", "gcp": "project"}
_ACCOUNT_FORM: Final = {
    "azure": re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"),
    "gcp": re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]"),
}
_LOOKS_LIKE_KEY_RE: Final = re.compile(r"(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}")

DEFAULT_BOTO_CONFIG: Final = Config(retries={"max_attempts": 5, "mode": "standard"})
REGION_RE: Final = re.compile(r"^[a-z]{2}(-gov|-iso[a-z]*)?-[a-z]+-\d$")


class ConnectionError(Exception):
    """Raised when a connections file or connection definition is invalid or unsafe."""


@dataclass(frozen=True)
class Connection:
    name: str
    profile: str | None = None
    role_arn: str | None = None
    external_id_env: str | None = None
    regions: tuple[str, ...] = ()
    enabled: bool = True
    cloud: str = "aws"
    account: str | None = None  # the subscription of Azure or the project of Google

    @property
    def expected_account_id(self) -> str | None:
        if not self.role_arn:
            return None
        m = _ROLE_ARN_RE.fullmatch(self.role_arn)
        return m.group(1) if m else None


def _check_no_inline_secrets(raw: dict[str, Any], where: str) -> None:
    for k, v in raw.items():
        if str(k).strip().lower() in _FORBIDDEN_KEYS:
            raise ConnectionError(f"{where} contains forbidden secret field '{k}'")
        if isinstance(v, str) and _LOOKS_LIKE_KEY_RE.search(v):
            raise ConnectionError(f"{where} field '{k}' looks like an AWS access key")


def load_connections(path: Path) -> list[Connection]:
    """Load and validate ``connections.toml``. Never returns inline secrets."""
    raw_bytes = Path(path).read_bytes()
    try:
        data = tomllib.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ConnectionError(f"cannot parse connections file: {exc}") from exc

    if not isinstance(data, dict):
        raise ConnectionError("connections file must be a TOML table")
    _check_no_inline_secrets(data, "top-level")

    entries = data.get("connections")
    if not isinstance(entries, list):
        raise ConnectionError("connections file must define [[connections]] entries")

    seen_names: set[str] = set()
    seen_role_accounts: set[str] = set()
    out: list[Connection] = []

    for idx, entry in enumerate(entries):
        where = f"connection[{idx}]"
        if not isinstance(entry, dict):
            raise ConnectionError(f"{where} must be a table")
        _check_no_inline_secrets(entry, where)

        name = str(entry.get("name") or "").strip()
        if not _NAME_RE.fullmatch(name):
            raise ConnectionError(f"{where} has an invalid name")
        if name in seen_names:
            raise ConnectionError(f"duplicate connection name: {name}")
        seen_names.add(name)

        enabled = entry.get("enabled", True)
        if not isinstance(enabled, bool):
            raise ConnectionError(f"{name}: enabled must be a boolean")

        cloud = entry.get("cloud", "aws")
        if cloud not in ("aws", *_ACCOUNT_OF):
            raise ConnectionError(f"{name}: cloud must be aws, azure or gcp")
        if cloud != "aws":
            out.append(_other_cloud(entry, name, cloud, enabled))
            continue

        profile = entry.get("profile")
        role_arn = entry.get("role_arn")
        ext_env = entry.get("external_id_env")

        if bool(profile) == bool(role_arn):
            raise ConnectionError(f"{name}: specify exactly one of profile or role_arn")

        if profile is not None:
            profile = str(profile).strip()
            if not profile:
                raise ConnectionError(f"{name}: profile must not be empty")
            if ext_env is not None:
                raise ConnectionError(f"{name}: external_id_env is only valid with role_arn")

        if role_arn is not None:
            role_arn = str(role_arn).strip()
            m = _ROLE_ARN_RE.fullmatch(role_arn)
            if not m:
                raise ConnectionError(f"{name}: invalid role_arn format")
            if enabled:
                acct = m.group(1)
                if acct in seen_role_accounts:
                    raise ConnectionError(
                        f"duplicate enabled connection for account ending in {acct[-4:]}"
                    )
                seen_role_accounts.add(acct)
            if not isinstance(ext_env, str) or not _ENV_NAME_RE.fullmatch(ext_env.strip()):
                raise ConnectionError(
                    f"{name}: role_arn requires external_id_env naming an environment variable"
                )
            ext_env = ext_env.strip()

        raw_regions = entry.get("regions", [])
        if not isinstance(raw_regions, list) or not all(
            isinstance(r, str) and r.strip() for r in raw_regions
        ):
            raise ConnectionError(f"{name}: regions must be a list of non-empty strings")
        regions = tuple(sorted({r.strip() for r in raw_regions}))
        wrong = [r for r in regions if not REGION_RE.match(r)]
        if wrong:
            raise ConnectionError(f"{name}: {wrong[0][:40]!r} is not a region name")

        out.append(
            Connection(
                name=name,
                profile=profile,
                role_arn=role_arn,
                external_id_env=ext_env,
                regions=regions,
                enabled=enabled,
            )
        )
    accounts = [(c.cloud, c.account) for c in out if c.account and c.enabled]
    if len(set(accounts)) != len(accounts):
        raise ConnectionError("two enabled connections name the same account")
    return out


def _other_cloud(entry: dict[str, Any], name: str, cloud: str, enabled: bool) -> Connection:
    """An account of Azure or Google. It is signed in to as the computer is: nothing of a sign-in
    stands in the file."""
    field = _ACCOUNT_OF[cloud]
    extra = sorted(set(entry) - {"name", "cloud", "enabled", field})
    if extra:
        raise ConnectionError(f"{name}: {extra[0][:40]!r} is not a setting of a {cloud} account")
    account = entry.get(field)
    account = account.strip().lower() if isinstance(account, str) else ""
    if not _ACCOUNT_FORM[cloud].fullmatch(account):
        raise ConnectionError(f"{name}: a {cloud} account needs its {field} id")
    return Connection(name=name, enabled=enabled, cloud=cloud, account=account)


def generate_external_id() -> str:
    """Return a fresh random external ID. Saves nothing."""
    return f"csx-{secrets.token_urlsafe(32)}"


def render_role_cloudformation(trusted_account_id: str) -> str:
    """Render a CloudFormation JSON template for the read-only CloudSpartanX role."""
    cleaned = str(trusted_account_id or "").strip()
    if not _ACCOUNT_ID_RE.fullmatch(cleaned):
        raise ValueError("trusted_account_id must be a 12-digit AWS account number")
    actions = sorted(READ_ONLY_IAM_ACTIONS)
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Description": "CloudSpartanX read-only scanning role (no write permissions).",
        "Parameters": {
            "ExternalId": {
                "Type": "String",
                "Description": "Unique external ID required when assuming this role (no default).",
                "MinLength": 16,
                "MaxLength": 128,
                "NoEcho": True,
            },
            "RoleName": {
                "Type": "String",
                "Default": "CloudSpartanXReadOnly",
                "Description": "Name for the read-only IAM role.",
            },
        },
        "Resources": {
            "CloudSpartanXReadOnlyRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "RoleName": {"Ref": "RoleName"},
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {"AWS": f"arn:aws:iam::{cleaned}:root"},
                                "Action": "sts:AssumeRole",
                                "Condition": {
                                    "StringEquals": {"sts:ExternalId": {"Ref": "ExternalId"}}
                                },
                            }
                        ],
                    },
                    "Policies": [
                        {
                            "PolicyName": "CloudSpartanXReadOnlyPolicy",
                            "PolicyDocument": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {
                                        "Sid": "CloudSpartanXReadOnly",
                                        "Effect": "Allow",
                                        "Action": actions,
                                        "Resource": "*",
                                    }
                                ],
                            },
                        }
                    ],
                },
            }
        },
        "Outputs": {
            "RoleArn": {
                "Description": "ARN of the read-only role for connections.toml",
                "Value": {"Fn::GetAtt": ["CloudSpartanXReadOnlyRole", "Arn"]},
            }
        },
    }
    return json.dumps(template, indent=2, sort_keys=True) + "\n"


def open_connection_session(
    conn: Connection,
    *,
    region: str = "us-east-1",
    allow_real_aws: bool = False,
    base_session: boto3.Session | None = None,
) -> tuple[boto3.Session, str]:
    """Open a guarded session for ``conn`` and return ``(session, account_id)``.

    For ``role_arn`` connections, assumes the role through the guarded base session and
    verifies that ``GetCallerIdentity().Account`` matches the account in ``role_arn``.
    """
    if not conn.enabled:
        raise ConnectionError(f"connection '{conn.name}' is disabled")

    if conn.profile:
        session = boto3.Session(profile_name=conn.profile, region_name=region)
        install_read_only_guard(session)
        if not allow_real_aws and not is_moto_active(session):
            raise ConnectionError("real AWS is refused unless allow_real_aws is set")
        ident = session.client("sts", config=DEFAULT_BOTO_CONFIG).get_caller_identity()
        account_id = str(ident.get("Account", ""))
        if not _ACCOUNT_ID_RE.fullmatch(account_id):
            raise ConnectionError(f"{conn.name}: GetCallerIdentity returned invalid account ID")
        return session, account_id

    assert conn.role_arn and conn.external_id_env
    ext_id = os.environ.get(conn.external_id_env, "").strip()
    if not ext_id:
        raise ConnectionError(
            f"{conn.name}: environment variable {conn.external_id_env} is not set"
        )

    starter = base_session or boto3.Session(region_name=region)
    install_read_only_guard(starter)
    if not allow_real_aws and not is_moto_active(starter):
        raise ConnectionError("real AWS is refused unless allow_real_aws is set")

    sts = starter.client("sts", config=DEFAULT_BOTO_CONFIG)
    resp = sts.assume_role(
        RoleArn=conn.role_arn,
        RoleSessionName=f"cloudspartanx-{conn.name[:32]}",
        ExternalId=ext_id,
    )
    creds = resp["Credentials"]
    assumed = boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
        region_name=region,
    )
    install_read_only_guard(assumed)

    ident = assumed.client("sts", config=DEFAULT_BOTO_CONFIG).get_caller_identity()
    actual_account = str(ident.get("Account", ""))
    expected_account = conn.expected_account_id
    if not _ACCOUNT_ID_RE.fullmatch(actual_account):
        raise ConnectionError(f"{conn.name}: GetCallerIdentity returned invalid account ID")
    if actual_account != expected_account:
        exp_last4 = expected_account[-4:] if expected_account else "????"
        raise ConnectionError(
            f"{conn.name}: assumed role resolved to wrong account "
            f"(ending in {actual_account[-4:]}, expected {exp_last4})"
        )
    return assumed, actual_account


def session_factory(conn: Connection, session: boto3.Session) -> Callable[[str], boto3.Session]:
    """A new guarded session for any region, with the login of an opened connection."""
    if conn.profile:

        def make(region: str) -> boto3.Session:
            out = boto3.Session(profile_name=conn.profile, region_name=region)
            install_read_only_guard(out)
            return out

        return make
    keys = session.get_credentials().get_frozen_credentials()

    def make_from_keys(region: str) -> boto3.Session:
        out = boto3.Session(
            aws_access_key_id=keys.access_key,
            aws_secret_access_key=keys.secret_key,
            aws_session_token=keys.token,
            region_name=region,
        )
        install_read_only_guard(out)
        return out

    return make_from_keys


def connection_reason(exc: Exception) -> str:
    """Why a connection does not open. Never holds a message of AWS or a secret."""
    return str(exc) if isinstance(exc, ConnectionError) else error_code(exc)


def check_connection(
    conn: Connection,
    *,
    region: str | None = None,
    allow_real_aws: bool = False,
    base_session: boto3.Session | None = None,
) -> dict[str, Any]:
    """Probe one connection and classify it as ``ready``, ``limited``, ``broken`` or ``off``."""
    if not conn.enabled:
        return {
            "name": conn.name,
            "state": "off",
            "note": "",
            "account_last4": None,
            "refused": [],
            "not_tested": [],
            "error": None,
        }

    probe_region = region or (conn.regions[0] if conn.regions else "us-east-1")
    try:
        session, account_id = open_connection_session(
            conn,
            region=probe_region,
            allow_real_aws=allow_real_aws,
            base_session=base_session,
        )
    except Exception as exc:
        return {
            "name": conn.name,
            "state": "broken",
            "note": "",
            "account_last4": None,
            "refused": [],
            "not_tested": [],
            "error": connection_reason(exc),
        }

    refused, not_tested = probe_reads(session, DEFAULT_BOTO_CONFIG)
    note = ""
    if not_tested:
        note = f"{len(not_tested)} reads were not tested"
    return {
        "name": conn.name,
        "state": "limited" if refused else "ready",
        "note": note,
        "account_last4": account_id[-4:],
        "refused": refused,
        "not_tested": not_tested,
        "error": None,
    }


def ensure_unique_accounts(resolved: list[tuple[Connection, str]]) -> None:
    """Refuse two enabled connections that resolve to the same 12-digit AWS account."""
    seen: dict[str, str] = {}
    for conn, account_id in resolved:
        prev = seen.get(account_id)
        if prev is not None and prev != conn.name:
            raise ConnectionError(
                f"connections '{prev}' and '{conn.name}' point to the same AWS account "
                f"(ending in {account_id[-4:]})"
            )
        seen[account_id] = conn.name
