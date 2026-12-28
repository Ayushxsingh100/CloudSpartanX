"""Extended read-only AWS checks for Phase 7F (RDS, Lambda, Encryption, Logging).

All new finding types are report-only (``auto_fix_allowed = False``).
Lambda environment variables are stripped immediately upon reading the API
response and are never stored, returned, or logged.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Final

OUTDATED_LAMBDA_RUNTIMES_AS_OF: Final = "2026-12-28"
OUTDATED_LAMBDA_RUNTIMES: Final[frozenset[str]] = frozenset(
    {
        "python3.7",
        "python3.8",
        "python3.9",
        "nodejs14.x",
        "nodejs16.x",
        "nodejs18.x",
        "dotnetcore3.1",
        "dotnet6",
        "ruby2.7",
        "go1.x",
        "java8",
    }
)


@dataclass(frozen=True)
class ExtendedFinding:
    finding_type: str
    severity: str
    service: str
    resource_type: str
    aws_id: str
    cause: str
    description: str
    required_reads: tuple[str, ...]
    internet_reachable: bool | None = None
    reaches_db: bool | None = None
    sensitive_data: bool | None = None


@dataclass
class ExtendedScanResult:
    findings: list[ExtendedFinding] = field(default_factory=list)
    coverage: dict[str, str] = field(default_factory=dict)
    not_checked: list[str] = field(default_factory=list)
    volumes: tuple[dict[str, Any], ...] = ()
    flow_logs: tuple[dict[str, Any], ...] = ()
    lambda_functions: tuple[dict[str, Any], ...] = ()
    kms_keys: tuple[dict[str, Any], ...] = ()
    cloudtrails: tuple[dict[str, Any], ...] = ()
    s3_bucket_details: dict[str, dict[str, Any]] = field(default_factory=dict)


def _strip_lambda_env(fn: dict[str, Any]) -> dict[str, Any]:
    """Keep ONLY allowlisted non-secret Lambda metadata; drop Environment immediately."""
    return {
        "FunctionName": str(fn.get("FunctionName") or ""),
        "FunctionArn": str(fn.get("FunctionArn") or ""),
        "Runtime": str(fn.get("Runtime") or ""),
        "Handler": str(fn.get("Handler") or ""),
    }


def _policy_is_public(policy_doc: str | dict[str, Any]) -> bool:
    """Return True if a Lambda resource policy allows Principal '*' without an Account condition."""
    try:
        doc = json.loads(policy_doc) if isinstance(policy_doc, str) else policy_doc
    except (ValueError, TypeError):
        return False
    if not isinstance(doc, dict):
        return False
    stmts = doc.get("Statement")
    if isinstance(stmts, dict):
        stmts = [stmts]
    if not isinstance(stmts, list):
        return False
    for stmt in stmts:
        if not isinstance(stmt, dict):
            continue
        if stmt.get("Effect") != "Allow":
            continue
        principal = stmt.get("Principal")
        is_star = principal == "*" or (
            isinstance(principal, dict)
            and (principal.get("AWS") == "*" or principal.get("AWS") == ["*"])
        )
        if not is_star:
            continue
        cond = stmt.get("Condition")
        if isinstance(cond, dict) and cond:
            # Conservative: only treat explicit SourceAccount / PrincipalOrgID restriction as safe.
            flat = json.dumps(cond)
            if "AWS:SourceAccount" in flat or "aws:PrincipalOrgID" in flat:
                continue
        return True
    return False


def _is_access_denied(exc: Exception) -> str:
    resp = getattr(exc, "response", None)
    if isinstance(resp, dict):
        code = resp.get("Error", {}).get("Code")
        if code:
            return str(code)
    return type(exc).__name__


def _paginate_safe(
    client: Any,
    service: str,
    op_name: str,
    key: str,
    read_name: str,
    coverage: dict[str, str],
    not_checked: list[str],
    **kwargs: Any,
) -> list[dict[str, Any]]:
    """Paginate a list/describe call and record complete / partial / failed coverage."""
    items: list[dict[str, Any]] = []
    try:
        if client.can_paginate(op_name):
            paginator = client.get_paginator(op_name)
            for page in paginator.paginate(**kwargs):
                items.extend(page.get(key) or [])
        else:
            token: str | None = None
            while True:
                req = dict(kwargs)
                if token:
                    req["NextToken"] = token
                page = getattr(client, op_name)(**req)
                items.extend(page.get(key) or [])
                token = page.get("NextToken") or page.get("Marker")
                if not token:
                    break
        coverage[read_name] = "complete"
        return items
    except Exception as exc:
        coverage[read_name] = "partial" if items else "failed"
        not_checked.append(f"{service}:{op_name} could not be read ({_is_access_denied(exc)})")
        return items


def check_rds_instances(
    db_instances: list[dict[str, Any]] | tuple[dict[str, Any], ...],
) -> list[ExtendedFinding]:
    """Check RDS instances for public access, encryption, backups, and deletion protection."""
    findings: list[ExtendedFinding] = []
    for db in db_instances:
        db_id = str(db.get("DBInstanceIdentifier") or "")
        if not db_id:
            continue
        if db.get("PubliclyAccessible") is True:
            findings.append(
                ExtendedFinding(
                    finding_type="RDS_PUBLICLY_ACCESSIBLE",
                    severity="High",
                    service="rds",
                    resource_type="db_instance",
                    aws_id=db_id,
                    cause="publicly_accessible=true",
                    description=f"RDS instance {db_id} is publicly accessible",
                    required_reads=("rds:db_instances",),
                    internet_reachable=True,
                    reaches_db=True,
                    sensitive_data=True,
                )
            )
        if db.get("StorageEncrypted") is False:
            findings.append(
                ExtendedFinding(
                    finding_type="RDS_STORAGE_UNENCRYPTED",
                    severity="High",
                    service="rds",
                    resource_type="db_instance",
                    aws_id=db_id,
                    cause="storage_encrypted=false",
                    description=f"RDS instance {db_id} storage is not encrypted",
                    required_reads=("rds:db_instances",),
                    internet_reachable=None,
                    reaches_db=True,
                    sensitive_data=True,
                )
            )
        retention = db.get("BackupRetentionPeriod")
        if retention is not None and int(retention) == 0:
            findings.append(
                ExtendedFinding(
                    finding_type="RDS_NO_BACKUPS",
                    severity="Medium",
                    service="rds",
                    resource_type="db_instance",
                    aws_id=db_id,
                    cause="backup_retention_period=0",
                    description=f"RDS instance {db_id} has automated backups disabled",
                    required_reads=("rds:db_instances",),
                    internet_reachable=False,
                    reaches_db=True,
                    sensitive_data=True,
                )
            )
        if db.get("DeletionProtection") is False:
            findings.append(
                ExtendedFinding(
                    finding_type="RDS_NO_DELETION_PROTECTION",
                    severity="Low",
                    service="rds",
                    resource_type="db_instance",
                    aws_id=db_id,
                    cause="deletion_protection=false",
                    description=f"RDS instance {db_id} does not have deletion protection enabled",
                    required_reads=("rds:db_instances",),
                    internet_reachable=False,
                    reaches_db=True,
                    sensitive_data=True,
                )
            )
    return findings


def run_extended_checks(
    session: Any,
    *,
    vpcs: tuple[dict[str, Any], ...] | list[dict[str, Any]] = (),
    db_instances: tuple[dict[str, Any], ...] | list[dict[str, Any]] = (),
    s3_buckets: tuple[str, ...] | list[str] = (),
    s3_pab_map: dict[str, bool | None] | None = None,
) -> ExtendedScanResult:
    """Run all Phase 7F read-only checks. Missing permissions mark Not checked and continue."""
    res = ExtendedScanResult()
    res.findings.extend(check_rds_instances(db_instances))

    # --- EBS volume encryption ---
    ec2 = session.client("ec2")
    volumes = _paginate_safe(
        ec2, "ec2", "describe_volumes", "Volumes", "ec2:volumes", res.coverage, res.not_checked
    )
    res.volumes = tuple(volumes)
    for vol in volumes:
        vid = str(vol.get("VolumeId") or "")
        if vid and vol.get("Encrypted") is False:
            res.findings.append(
                ExtendedFinding(
                    finding_type="EBS_VOLUME_UNENCRYPTED",
                    severity="Medium",
                    service="ec2",
                    resource_type="volume",
                    aws_id=vid,
                    cause="encrypted=false",
                    description=f"EBS volume {vid} is not encrypted",
                    required_reads=("ec2:volumes",),
                    internet_reachable=False,
                    reaches_db=False,
                    sensitive_data=True,
                )
            )

    # --- VPC flow logs ---
    flow_logs = _paginate_safe(
        ec2, "ec2", "describe_flow_logs", "FlowLogs", "ec2:flow_logs", res.coverage, res.not_checked
    )
    res.flow_logs = tuple(flow_logs)
    if res.coverage.get("ec2:flow_logs") == "complete":
        logged_vpcs = {
            str(fl.get("ResourceId"))
            for fl in flow_logs
            if fl.get("ResourceId") and fl.get("FlowLogStatus") != "DELETED"
        }
        for vpc in vpcs:
            vpc_id = str(vpc.get("VpcId") or "")
            if vpc_id and vpc_id not in logged_vpcs:
                res.findings.append(
                    ExtendedFinding(
                        finding_type="VPC_FLOW_LOGS_MISSING",
                        severity="Medium",
                        service="ec2",
                        resource_type="vpc",
                        aws_id=vpc_id,
                        cause="flow_logs=missing",
                        description=f"VPC {vpc_id} has no active flow logs",
                        required_reads=("ec2:vpcs", "ec2:flow_logs"),
                        internet_reachable=False,
                        reaches_db=False,
                        sensitive_data=False,
                    )
                )

    # --- S3 default encryption & access logging ---
    s3 = session.client("s3")
    pab_map = s3_pab_map or {}
    enc_failed = False
    log_failed = False
    for bname in s3_buckets:
        entry: dict[str, Any] = {
            "public_access_blocked": pab_map.get(bname),
            "default_encryption": None,
            "access_logging": None,
        }
        try:
            enc = s3.get_bucket_encryption(Bucket=bname)
            rules = (enc.get("ServerSideEncryptionConfiguration") or {}).get("Rules") or []
            entry["default_encryption"] = bool(rules)
            if not rules:
                res.findings.append(
                    ExtendedFinding(
                        finding_type="S3_DEFAULT_ENCRYPTION_MISSING",
                        severity="Medium",
                        service="s3",
                        resource_type="bucket",
                        aws_id=bname,
                        cause="default_encryption=missing",
                        description=f"S3 bucket {bname} has no default encryption",
                        required_reads=("s3:buckets", "s3:encryption"),
                        internet_reachable=None,
                        reaches_db=False,
                        sensitive_data=True,
                    )
                )
        except Exception as exc:
            code = _is_access_denied(exc)
            if code in ("ServerSideEncryptionConfigurationNotFoundError",):
                entry["default_encryption"] = False
                res.findings.append(
                    ExtendedFinding(
                        finding_type="S3_DEFAULT_ENCRYPTION_MISSING",
                        severity="Medium",
                        service="s3",
                        resource_type="bucket",
                        aws_id=bname,
                        cause="default_encryption=missing",
                        description=f"S3 bucket {bname} has no default encryption",
                        required_reads=("s3:buckets", "s3:encryption"),
                        internet_reachable=None,
                        reaches_db=False,
                        sensitive_data=True,
                    )
                )
            else:
                enc_failed = True
                res.not_checked.append(f"s3:get_bucket_encryption failed for {bname} ({code})")

        try:
            logging_cfg = s3.get_bucket_logging(Bucket=bname)
            enabled = bool(logging_cfg.get("LoggingEnabled"))
            entry["access_logging"] = enabled
            if not enabled:
                res.findings.append(
                    ExtendedFinding(
                        finding_type="S3_ACCESS_LOGS_MISSING",
                        severity="Low",
                        service="s3",
                        resource_type="bucket",
                        aws_id=bname,
                        cause="access_logging=disabled",
                        description=f"S3 bucket {bname} has no server access logging",
                        required_reads=("s3:buckets", "s3:logging"),
                        internet_reachable=False,
                        reaches_db=False,
                        sensitive_data=False,
                    )
                )
        except Exception as exc:
            log_failed = True
            res.not_checked.append(
                f"s3:get_bucket_logging failed for {bname} ({_is_access_denied(exc)})"
            )
        res.s3_bucket_details[bname] = entry

    res.coverage["s3:encryption"] = "failed" if enc_failed else "complete"
    res.coverage["s3:logging"] = "failed" if log_failed else "complete"

    # --- Lambda (NEVER retain Environment variables) ---
    lam = session.client("lambda")
    raw_fns = _paginate_safe(
        lam,
        "lambda",
        "list_functions",
        "Functions",
        "lambda:functions",
        res.coverage,
        res.not_checked,
    )
    sanitized_fns: list[dict[str, Any]] = []
    for raw_fn in raw_fns:
        fn = _strip_lambda_env(raw_fn)
        fname = fn["FunctionName"]
        if not fname:
            continue
        runtime = fn["Runtime"]
        if runtime in OUTDATED_LAMBDA_RUNTIMES:
            res.findings.append(
                ExtendedFinding(
                    finding_type="LAMBDA_OUTDATED_RUNTIME",
                    severity="Medium",
                    service="lambda",
                    resource_type="function",
                    aws_id=fname,
                    cause=f"runtime={runtime} (outdated as of {OUTDATED_LAMBDA_RUNTIMES_AS_OF})",
                    description=f"Lambda function {fname} uses outdated runtime {runtime}",
                    required_reads=("lambda:functions",),
                    internet_reachable=None,
                    reaches_db=None,
                    sensitive_data=None,
                )
            )
        url_auth_type: str | None = None
        try:
            url_cfg = lam.get_function_url_config(FunctionName=fname)
            url_auth_type = str(url_cfg.get("AuthType") or "")
            if url_auth_type == "NONE":
                res.findings.append(
                    ExtendedFinding(
                        finding_type="LAMBDA_PUBLIC_URL_NO_AUTH",
                        severity="High",
                        service="lambda",
                        resource_type="function",
                        aws_id=fname,
                        cause="function_url_auth=NONE",
                        description=f"Lambda function {fname} has a public URL with AuthType=NONE",
                        required_reads=("lambda:functions",),
                        internet_reachable=True,
                        reaches_db=None,
                        sensitive_data=None,
                    )
                )
        except Exception as exc:
            code = _is_access_denied(exc)
            if code != "ResourceNotFoundException":
                res.not_checked.append(
                    f"lambda:get_function_url_config failed for {fname} ({code})"
                )
        public_policy = False
        try:
            pol_resp = lam.get_policy(FunctionName=fname)
            if _policy_is_public(pol_resp.get("Policy", "")):
                public_policy = True
                res.findings.append(
                    ExtendedFinding(
                        finding_type="LAMBDA_PUBLIC_POLICY",
                        severity="High",
                        service="lambda",
                        resource_type="function",
                        aws_id=fname,
                        cause="policy_principal=*",
                        description=f"Lambda function {fname} resource policy allows public invoke",
                        required_reads=("lambda:functions",),
                        internet_reachable=True,
                        reaches_db=None,
                        sensitive_data=None,
                    )
                )
        except Exception as exc:
            code = _is_access_denied(exc)
            if code != "ResourceNotFoundException":
                res.not_checked.append(f"lambda:get_policy failed for {fname} ({code})")
        fn["UrlAuthType"] = url_auth_type
        fn["PublicPolicy"] = public_policy
        sanitized_fns.append(fn)
    res.lambda_functions = tuple(sanitized_fns)

    # --- KMS customer-managed key rotation ---
    kms = session.client("kms")
    raw_keys = _paginate_safe(
        kms, "kms", "list_keys", "Keys", "kms:keys", res.coverage, res.not_checked
    )
    kms_records: list[dict[str, Any]] = []
    for k in raw_keys:
        kid = str(k.get("KeyId") or "")
        if not kid:
            continue
        try:
            meta = kms.describe_key(KeyId=kid).get("KeyMetadata") or {}
            manager = str(meta.get("KeyManager") or "")
            spec = str(meta.get("KeySpec") or "")
            state = str(meta.get("KeyState") or "")
            rot_enabled: bool | None = None
            if manager == "CUSTOMER" and spec == "SYMMETRIC_DEFAULT" and state == "Enabled":
                rot = kms.get_key_rotation_status(KeyId=kid)
                rot_enabled = bool(rot.get("KeyRotationEnabled"))
                if not rot_enabled:
                    res.findings.append(
                        ExtendedFinding(
                            finding_type="KMS_ROTATION_DISABLED",
                            severity="Medium",
                            service="kms",
                            resource_type="key",
                            aws_id=kid,
                            cause="rotation_enabled=false",
                            description=f"Customer KMS key {kid} does not have rotation enabled",
                            required_reads=("kms:keys",),
                            internet_reachable=False,
                            reaches_db=False,
                            sensitive_data=True,
                        )
                    )
            kms_records.append(
                {
                    "KeyId": kid,
                    "KeyManager": manager,
                    "KeySpec": spec,
                    "KeyState": state,
                    "RotationEnabled": rot_enabled,
                }
            )
        except Exception as exc:
            res.coverage["kms:keys"] = "partial"
            res.not_checked.append(f"kms key check failed for {kid} ({_is_access_denied(exc)})")
    res.kms_keys = tuple(kms_records)

    # --- CloudTrail ---
    ct = session.client("cloudtrail")
    ct_records: list[dict[str, Any]] = []
    try:
        trails = ct.describe_trails().get("trailList") or []
        res.coverage["cloudtrail:trails"] = "complete"
        if not trails:
            res.findings.append(
                ExtendedFinding(
                    finding_type="CLOUDTRAIL_MISSING",
                    severity="High",
                    service="cloudtrail",
                    resource_type="trail",
                    aws_id="account",
                    cause="cloudtrail=missing",
                    description="No CloudTrail trail is configured",
                    required_reads=("cloudtrail:trails",),
                    internet_reachable=False,
                    reaches_db=False,
                    sensitive_data=False,
                )
            )
        else:
            has_multi_logging = False
            for tr in trails:
                tname = str(tr.get("Name") or "")
                tarn = str(tr.get("TrailARN") or tname)
                is_multi = bool(tr.get("IsMultiRegionTrail"))
                is_logging: bool | None = None
                try:
                    st = ct.get_trail_status(Name=tarn)
                    is_logging = bool(st.get("IsLogging"))
                except Exception as exc:
                    res.coverage["cloudtrail:trails"] = "partial"
                    res.not_checked.append(
                        f"cloudtrail:get_trail_status failed for {tname} ({_is_access_denied(exc)})"
                    )
                ct_records.append(
                    {
                        "Name": tname,
                        "IsMultiRegionTrail": is_multi,
                        "IsLogging": is_logging,
                    }
                )
                if is_multi and is_logging is True:
                    has_multi_logging = True
                if is_logging is False:
                    res.findings.append(
                        ExtendedFinding(
                            finding_type="CLOUDTRAIL_NOT_LOGGING",
                            severity="High",
                            service="cloudtrail",
                            resource_type="trail",
                            aws_id=tname,
                            cause="is_logging=false",
                            description=f"CloudTrail trail {tname} is not logging",
                            required_reads=("cloudtrail:trails",),
                            internet_reachable=False,
                            reaches_db=False,
                            sensitive_data=False,
                        )
                    )
                if not is_multi:
                    res.findings.append(
                        ExtendedFinding(
                            finding_type="CLOUDTRAIL_NOT_MULTI_REGION",
                            severity="Medium",
                            service="cloudtrail",
                            resource_type="trail",
                            aws_id=tname,
                            cause="is_multi_region_trail=false",
                            description=f"CloudTrail trail {tname} is not multi-region",
                            required_reads=("cloudtrail:trails",),
                            internet_reachable=False,
                            reaches_db=False,
                            sensitive_data=False,
                        )
                    )
            if not has_multi_logging and any(r["IsLogging"] is not None for r in ct_records):
                pass
    except Exception as exc:
        res.coverage["cloudtrail:trails"] = "failed"
        res.not_checked.append(f"cloudtrail:describe_trails failed ({_is_access_denied(exc)})")
    res.cloudtrails = tuple(ct_records)

    return res
