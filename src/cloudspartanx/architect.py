"""Phase 20 Architect: rule-based setup picker (12 tested setups, zero Terraform output)."""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Final


@dataclass(frozen=True)
class SetupSpec:
    setup_id: str
    title: str
    kinds: tuple[str, ...]
    needs_db: bool | None
    needs_files: bool | None
    ha: bool
    uses_lb: bool
    uses_k8s: bool
    min_monthly_usd: Decimal
    max_monthly_usd: Decimal
    parts: tuple[str, ...]
    not_chosen_reason: str


SETUPS: Final[tuple[SetupSpec, ...]] = (
    SetupSpec(
        "static-site",
        "Static website on S3 + CloudFront",
        ("static", "website", "docs", "blog"),
        False,
        True,
        False,
        False,
        False,
        Decimal("1"),
        Decimal("15"),
        ("S3 bucket (private)", "CloudFront CDN"),
        "No server needed for static HTML/CSS/JS.",
    ),
    SetupSpec(
        "single-server-db",
        "One small server with a managed database",
        ("web", "app", "api"),
        True,
        None,
        False,
        False,
        False,
        Decimal("25"),
        Decimal("80"),
        ("EC2 t3.micro", "RDS db.t3.micro (private)"),
        "Simpler and cheaper than load balancer or containers for small traffic.",
    ),
    SetupSpec(
        "small-container-app",
        "Small container app (ECS Fargate)",
        ("container", "docker", "microservice"),
        None,
        None,
        False,
        False,
        False,
        Decimal("20"),
        Decimal("120"),
        ("ECS Fargate task", "CloudWatch logs"),
        "Avoids Kubernetes complexity for a few services.",
    ),
    SetupSpec(
        "serverless-api",
        "Serverless API (Lambda + API Gateway + DynamoDB)",
        ("serverless", "lambda", "webhook"),
        None,
        None,
        True,
        False,
        False,
        Decimal("1"),
        Decimal("40"),
        ("API Gateway", "AWS Lambda", "DynamoDB on-demand"),
        "Scales to zero when idle.",
    ),
    SetupSpec(
        "planned-job",
        "Scheduled batch job (EventBridge + Lambda)",
        ("job", "cron", "batch", "schedule"),
        False,
        None,
        False,
        False,
        False,
        Decimal("1"),
        Decimal("20"),
        ("EventBridge schedule", "Lambda or Fargate task"),
        "No always-on server required.",
    ),
    SetupSpec(
        "gpu-training",
        "On-demand GPU training server",
        ("gpu", "ml", "training"),
        False,
        True,
        False,
        False,
        False,
        Decimal("150"),
        Decimal("1500"),
        ("EC2 g4dn.xlarge (stop after run)", "S3 dataset bucket"),
        "Stop the instance between training runs to avoid idle charges.",
    ),
    SetupSpec(
        "internal-tool",
        "Private internal tool (single EC2 + VPN/SSM)",
        ("internal", "admin", "backoffice"),
        None,
        None,
        False,
        False,
        False,
        Decimal("10"),
        Decimal("50"),
        ("EC2 t3.micro (private subnet)", "SSM Session Manager"),
        "No public IP or load balancer needed for staff-only access.",
    ),
    SetupSpec(
        "queue-worker",
        "Async queue worker (SQS + Lambda)",
        ("queue", "worker", "async"),
        False,
        None,
        True,
        False,
        False,
        Decimal("2"),
        Decimal("50"),
        ("SQS queue", "Lambda worker"),
        "Decouples bursts without paying for idle workers.",
    ),
    SetupSpec(
        "data-lake",
        "Small data lake (S3 + Athena)",
        ("analytics", "data", "lake", "bi"),
        False,
        True,
        True,
        False,
        False,
        Decimal("5"),
        Decimal("100"),
        ("S3 bucket (encrypted)", "Athena queries"),
        "Pay per query instead of an always-on warehouse.",
    ),
    SetupSpec(
        "ha-web-app",
        "High-availability web app (ALB + multi-AZ servers + RDS)",
        ("web", "app", "saas"),
        True,
        None,
        True,
        True,
        False,
        Decimal("120"),
        Decimal("400"),
        ("Application Load Balancer", "2x EC2 in 2 AZs", "RDS Multi-AZ"),
        "Only chosen when high availability is explicitly required.",
    ),
    SetupSpec(
        "k8s-platform",
        "Multi-team Kubernetes platform (EKS)",
        ("kubernetes", "k8s", "eks"),
        None,
        None,
        True,
        True,
        True,
        Decimal("250"),
        Decimal("1200"),
        ("EKS cluster", "Managed node group", "Load Balancer"),
        "Only chosen when Kubernetes is explicitly requested.",
    ),
    SetupSpec(
        "file-drop",
        "Encrypted file drop / backup vault",
        ("backup", "archive", "upload"),
        False,
        True,
        True,
        False,
        False,
        Decimal("2"),
        Decimal("50"),
        ("S3 bucket with versioning & public access block", "KMS key"),
        "No compute needed for object storage and backups.",
    ),
)


def recommend_setup(
    *,
    kind: str | None = None,
    needs_db: bool | None = None,
    ha: bool | None = None,
    budget_usd: Decimal | None = None,
    region: str | None = None,
    users: int | None = None,
) -> dict[str, Any]:
    """Recommend one of the 12 tested setups by clear facts (never invents Terraform)."""
    questions: list[str] = []
    if not kind:
        questions.append(
            "What kind of app is this (static, web, container, serverless, job, gpu, "
            "internal, queue, analytics, k8s, backup)?"
        )
    if needs_db is None and kind in ("web", "app", "api", "saas"):
        questions.append("Does it need a relational database?")
    if budget_usd is None:
        questions.append("What is your monthly budget in USD?")
    if questions:
        return {"status": "needs_info", "questions": questions[:3]}

    k = str(kind).strip().lower()
    matches = [s for s in SETUPS if k in s.kinds]
    if not matches:
        return {"status": "no_match", "message": "no tested setup fits"}

    # Prefer HA only when requested; avoid k8s/LB unless explicitly needed.
    if ha is True:
        ha_matches = [s for s in matches if s.ha]
        if ha_matches:
            matches = ha_matches
    elif ha is False:
        non_ha = [s for s in matches if not s.ha]
        if non_ha:
            matches = non_ha

    if needs_db is True:
        db_matches = [s for s in matches if s.needs_db is True]
        if db_matches:
            matches = db_matches
    elif needs_db is False:
        no_db = [s for s in matches if s.needs_db is not True]
        if no_db:
            matches = no_db

    matches.sort(key=lambda s: s.min_monthly_usd)
    chosen = matches[0]
    over_budget = budget_usd is not None and chosen.min_monthly_usd > budget_usd
    price_note = "at least " if not region else ""
    return {
        "status": "over_budget" if over_budget else "ok",
        "setup_id": chosen.setup_id,
        "title": chosen.title,
        "parts": list(chosen.parts),
        "uses_lb": chosen.uses_lb,
        "uses_k8s": chosen.uses_k8s,
        "estimate_usd_month": (
            f"{price_note}${chosen.min_monthly_usd}-${chosen.max_monthly_usd}/month"
        ),
        "excluded": ["traffic", "taxes", "discounts"],
        "over_budget": over_budget,
        "why_not_others": chosen.not_chosen_reason,
        "users": users,
        "region": region or "unknown",
    }
