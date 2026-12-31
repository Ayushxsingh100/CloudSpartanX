"""Phase 20 Architect: rule-based setup picker (12 tested setups, zero Terraform output).

No AI reads the request. Prices come from the price file of the region.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Final

from cloudspartanx.cost import HOURS_PER_MONTH
from cloudspartanx.money import load_region_prices, price_date, table_price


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
        ("S3 bucket with versioning & public access block", "KMS key"),
        "No compute needed for object storage and backups.",
    ),
)


_SERVER: Final = ("ec2_hourly_usd", "t3.micro", 1)
_SMALL_DISK: Final = ("ebs_gb_month_usd", "gp3", 8)
# setup -> (what has a price: table, entry, amount) and (parts for which there is no price)
_Priced = tuple[tuple[str, str, int], ...]
PRICES: Final[dict[str, tuple[_Priced, tuple[str, ...]]]] = {
    "static-site": ((), ("S3 storage and requests", "CloudFront")),
    "single-server-db": (
        (
            _SERVER,
            _SMALL_DISK,
            ("rds_hourly_usd", "postgres|single|db.t3.micro", 1),
            ("rds_gb_month_usd", "gp2|single", 20),
        ),
        (),
    ),
    "small-container-app": ((), ("Fargate task", "CloudWatch logs")),
    "serverless-api": ((), ("API Gateway", "Lambda", "DynamoDB")),
    "planned-job": ((), ("EventBridge schedule", "Lambda or Fargate run")),
    "gpu-training": (
        (("ec2_hourly_usd", "g4dn.xlarge", 1), ("ebs_gb_month_usd", "gp3", 100)),
        ("S3 dataset storage",),
    ),
    "internal-tool": ((_SERVER, _SMALL_DISK), ()),
    "queue-worker": ((), ("SQS queue", "Lambda worker")),
    "data-lake": ((), ("S3 storage", "Athena queries")),
    "ha-web-app": (
        (
            ("load_balancer_hourly_usd", "application", 1),
            ("ec2_hourly_usd", "t3.micro", 2),
            ("ebs_gb_month_usd", "gp3", 16),
            ("public_ip_hourly_usd", "", 2),
            ("rds_hourly_usd", "postgres|multi|db.t3.micro", 1),
            ("rds_gb_month_usd", "gp2|multi", 20),
        ),
        (),
    ),
    "k8s-platform": (
        (
            ("load_balancer_hourly_usd", "application", 1),
            ("ec2_hourly_usd", "t3.large", 2),
            ("ebs_gb_month_usd", "gp3", 40),
        ),
        ("EKS control plane",),
    ),
    "file-drop": ((), ("S3 storage", "KMS key")),
}


def monthly_price(setup_id: str, region: str | None) -> tuple[Decimal, list[str], str]:
    """(known cost of a month, parts without a price, date of the prices)."""
    priced, without = PRICES[setup_id]
    prices = load_region_prices(region) if region else None
    total = Decimal(0)
    missing = list(without)
    for table, entry, amount in priced:
        hourly = table_price(prices, f"{table}#{entry}#{amount}")
        if hourly is None:
            missing.append(f"{entry or table} (no price for the region)")
        else:
            total += hourly * HOURS_PER_MONTH
    return total.quantize(Decimal("0.01")), missing, price_date(prices)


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
    if budget_usd is not None and not budget_usd >= 0:
        raise ValueError("the budget cannot be below 0")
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
        if not region:
            questions.append("In which AWS region should it run?")
        return {"status": "needs_info", "questions": questions[:3]}

    k = str(kind).strip().lower()
    matches = [s for s in SETUPS if k in s.kinds]
    if not matches:
        return {"status": "no_match", "message": "no tested setup fits"}

    # A need that no setup of this kind meets is said; no other setup is offered instead.
    unmet = []
    if needs_db is True:
        matches = [s for s in matches if s.needs_db is True]
        if not matches:
            unmet.append("a relational database")
    elif needs_db is False:
        matches = [s for s in matches if s.needs_db is not True]
        if not matches:
            unmet.append("no database")
    if ha is True and not unmet:
        matches = [s for s in matches if s.ha]
        if not matches:
            unmet.append("it must not go down")
    if unmet:
        return {
            "status": "cannot_meet",
            "unmet": unmet,
            "message": f"no tested setup of kind {k} offers: {', '.join(unmet)}",
        }
    # High availability only when it was asked for, or when the kind has nothing else.
    if ha is not True:
        matches = [s for s in matches if not s.ha] or matches

    chosen = matches[0]
    total, missing, dated = monthly_price(chosen.setup_id, region)
    over_budget = budget_usd is not None and total > budget_usd
    out = {
        "status": "over_budget" if over_budget else "ok",
        "setup_id": chosen.setup_id,
        "title": chosen.title,
        "parts": list(chosen.parts),
        "uses_lb": chosen.uses_lb,
        "uses_k8s": chosen.uses_k8s,
        "estimate_usd_month": f"{'at least ' if missing else ''}${total}/month",
        "parts_without_price": missing,
        "price_date": dated,
        "excluded": ["traffic", "taxes", "discounts"],
        "over_budget": over_budget,
        "why_not_others": chosen.not_chosen_reason,
        "users": users,
        "region": region or "unknown",
    }
    if over_budget:
        out["budget_note"] = f"Over budget: at least ${total} a month, the budget is ${budget_usd}."
    elif missing:
        out["budget_note"] = "Whether it fits the budget is not known: some parts have no price."
    return out


_KIND_WORDS: Final = (  # the first that fits wins
    ("k8s", r"kubernetes|k8s|\beks\b"),
    ("gpu", r"\bgpu\b|model training|machine learning"),
    ("analytics", r"analytics|data lake|athena"),
    ("queue", r"\bqueue\b|background worker"),
    ("job", r"\bjob\b|cron|nightly|every night|scheduled|batch"),
    ("serverless", r"serverless|lambda|webhook"),
    ("container", r"docker|container|microservice"),
    ("backup", r"backup|archive|file drop"),
    ("internal", r"internal|admin tool|back ?office|staff only"),
    ("static", r"static|\bblog\b|landing page|brochure|documentation site"),
    ("web", r"\bweb|\bapp\b|\bapi\b|\bshop\b|\bsaas\b|website"),
)
_REGION_NAMES: Final = {
    "virginia": "us-east-1",
    "oregon": "us-west-2",
    "ireland": "eu-west-1",
    "frankfurt": "eu-central-1",
    "mumbai": "ap-south-1",
}
_DB_WORDS: Final = r"(?:database|postgres(?:ql)?|mysql|mariadb|\bsql\b)"
_HA_WORDS: Final = (
    r"must not go down|may not go down|can ?not go down|can't go down|never go down|"
    r"no downtime|highly available|high availability|always (?:be )?up|24/7"
)


def read_request(sentence: str) -> dict[str, Any]:
    """The facts that one sentence names. What it does not say stays unset."""
    text = " ".join(sentence.lower().split())
    facts: dict[str, Any] = {}
    refused = (
        r"(?:no|without|don't need|do not need|doesn't need|does not need|no need for)"
        r"(?: a| any)?(?: relational| sql)?"
    )
    if re.search(rf"\b{refused} {_DB_WORDS}", text):
        facts["needs_db"] = False
    elif re.search(_DB_WORDS, text):
        facts["needs_db"] = True
    if re.search(_HA_WORDS, text):
        facts["ha"] = True
    # "no kubernetes" does not ask for Kubernetes.
    wanted = re.sub(r"\b(?:no|without|not) (?:a |any )?[a-z0-9]+", " ", text)
    for kind, words in _KIND_WORDS:
        if re.search(words, wanted):
            facts["kind"] = kind
            break
    number = r"(\d+(?:,\d{3})*(?:\.\d+)?)"
    money = re.search(rf"\$ ?{number}", text) or re.search(rf"{number} ?(?:usd|dollars)", text)
    if money:
        facts["budget_usd"] = Decimal(money.group(1).replace(",", ""))
    users = re.search(r"(\d[\d,]*) users", text)
    if users:
        facts["users"] = int(users.group(1).replace(",", ""))
    region = re.search(r"\b[a-z]{2}-[a-z]+-\d\b", text)
    if region:
        facts["region"] = region.group(0)
    else:
        for name, code in _REGION_NAMES.items():
            if name in text:
                facts["region"] = code
    return facts
