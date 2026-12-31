"""Search the notes, the price tables and the notes about lines of an AWS bill (Phase 21).

Word search (BM25) is what runs. A vector search can be plugged in as ``embed`` and measured on the
same questions. It is off: no model made vectors for it, so there is no real result.
The fixer keeps its own search over ``knowledge.NOTES``. Nothing here changes it.
"""

from __future__ import annotations

import json
import math
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from cloudspartanx.knowledge import NOTES, Note
from cloudspartanx.rag import search

NOTES_DATE: Final = "2026-12-27"
BILL_NOTES_DATE: Final = "2026-12-31"
_DATA: Final = Path(__file__).parent / "data"
_BILL: Final = "https://docs.aws.amazon.com/cur/latest/userguide/what-is-cur.html"
_PLACES: Final = {
    "ap-south-1": "Mumbai India",
    "eu-central-1": "Frankfurt Germany",
    "eu-west-1": "Ireland",
    "us-east-1": "North Virginia",
    "us-west-2": "Oregon",
}

Embed = Callable[[list[str]], list[list[float]]]


@dataclass(frozen=True)
class Doc(Note):
    date: str = ""


# name, title, text. Written in our own words.
_BILL_NOTES: Final = (
    (
        "server-hours",
        "Bill line BoxUsage: hours a server ran",
        "BoxUsage lines are the hours an EC2 server ran, by instance type.",
    ),
    (
        "disk-storage",
        "Bill line EBS:VolumeUsage: disk storage",
        "EBS:VolumeUsage lines, such as VolumeUsage.gp3, are GB of disk kept per month, also for a "
        "stopped server or a disk attached to nothing.",
    ),
    (
        "disk-snapshots",
        "Bill line EBS:SnapshotUsage: disk snapshots",
        "EBS:SnapshotUsage is the GB of disk snapshots that are kept.",
    ),
    (
        "nat-hours",
        "Bill line NatGateway-Hours",
        "NatGateway-Hours is each hour a NAT gateway exists, with or without traffic.",
    ),
    (
        "nat-bytes",
        "Bill line NatGateway-Bytes",
        "NatGateway-Bytes is the GB that passed through a NAT gateway. High values mean much "
        "traffic "
        "goes out from private subnets.",
    ),
    (
        "transfer-out",
        "Bill line DataTransfer-Out-Bytes",
        "DataTransfer-Out-Bytes is data sent from AWS to the internet.",
    ),
    (
        "transfer-zones",
        "Bill line DataTransfer-Regional-Bytes",
        "DataTransfer-Regional-Bytes is data sent between availability zones of one region.",
    ),
    (
        "public-ip",
        "Bill line PublicIPv4:InUseAddress",
        "PublicIPv4:InUseAddress is each hour a public IPv4 address is in use.",
    ),
    (
        "idle-address",
        "Bill line PublicIPv4:IdleAddress: an elastic IP that is not attached",
        "PublicIPv4:IdleAddress is an elastic IP you pay for although it is not attached to a "
        "running resource.",
    ),
    (
        "load-balancer",
        "Bill lines LoadBalancerUsage and LCUUsage",
        "LoadBalancerUsage is each hour a load balancer exists. LCUUsage is its traffic units.",
    ),
    (
        "database-hours",
        "Bill line RDS InstanceUsage",
        "RDS InstanceUsage lines are the hours a database instance ran.",
    ),
    (
        "database-storage",
        "Bill line RDS storage, such as RDS:GP2-Storage",
        "RDS:GP2-Storage and similar lines are GB of database storage per month.",
    ),
    (
        "database-backup",
        "Bill line RDS ChargedBackupUsage",
        "RDS ChargedBackupUsage is the cost of database backup storage above the free amount.",
    ),
    (
        "s3-storage",
        "Bill line TimedStorage-ByteHrs in S3",
        "TimedStorage-ByteHrs is what is kept in S3, measured over time.",
    ),
    (
        "s3-requests",
        "Bill line S3 Requests-Tier1",
        "Requests-Tier1 and Requests-Tier2 are S3 requests, such as writing and reading objects.",
    ),
    (
        "logs",
        "Bill lines of CloudWatch logs: DataProcessing-Bytes",
        "DataProcessing-Bytes is log data taken in by CloudWatch logs. Keeping logs is a "
        "storage line.",
    ),
    (
        "tax",
        "Tax line on the invoice",
        "A Tax line is tax on the other charges. It depends on the billing address.",
    ),
    (
        "free-tier",
        "Free tier and credit lines",
        "Credit and free tier usage lines lower the invoice. When they end, the same use is paid.",
    ),
    (
        "kms-keys",
        "Bill line for KMS keys",
        "A KMS key you made has a monthly charge, and requests to it are counted too.",
    ),
    (
        "cost-explorer",
        "Charge for a Cost Explorer API request",
        "Each request to the Cost Explorer API is charged, about one cent. The console is not.",
    ),
    (
        "stopped-server",
        "A stopped server still costs money",
        "A stopped server has no BoxUsage, but its disks, snapshots and elastic IP "
        "are still charged.",
    ),
    (
        "cpu-credits",
        "Bill line CPUCredits on burstable servers",
        "CPUCredits lines, such as CPUCredits:t3, are extra CPU a t3 or t4g server used above its "
        "baseline.",
    ),
)


def _price_docs() -> list[Doc]:
    docs: list[Doc] = []
    for path in sorted(_DATA.glob("prices_*.json")):
        data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
        region = data["region"]
        place = f"{region} ({_PLACES.get(region, region)})"

        def add(
            kind: str,
            title: str,
            text: str,
            date: str,
            *,
            region: str = region,
            src: str = data["source"],
        ) -> None:
            source = src
            docs.append(Doc(f"price-{region}-{kind}", title, source, text, date))

        def table(rows: dict[str, str]) -> str:
            return "; ".join(f"{k} {v}" for k, v in sorted(rows.items()))

        day = data["price_date"]
        add(
            "ec2",
            f"Price of an EC2 server per hour in {place}",
            f"Server cost in USD per hour: {table(data['ec2_hourly_usd'])}",
            day,
        )
        add(
            "ebs",
            f"EBS disk price per GB month in {place}",
            f"Disk cost in USD: {table(data['ebs_gb_month_usd'])}",
            day,
        )
        add(
            "nat",
            f"NAT gateway price per hour in {place}",
            f"USD {data['nat_gateway_hourly_usd']} per hour.",
            day,
        )
        day = data["rds_price_date"]
        add(
            "rds",
            f"RDS database instance price per hour in {place}",
            f"postgres mysql mariadb, single or multi zone: {table(data['rds_hourly_usd'])}",
            day,
        )
        add(
            "rds-storage",
            f"RDS database storage price per GB month in {place}",
            f"USD: {table(data['rds_gb_month_usd'])}",
            day,
        )
        add(
            "load-balancer",
            f"Load balancer price per hour in {place}",
            f"application network classic, USD: {table(data['load_balancer_hourly_usd'])}",
            data["load_balancer_price_date"],
        )
        add(
            "public-ip",
            f"Public IPv4 address price per hour in {place}",
            f"USD {data['public_ip_hourly_usd']} per hour.",
            data["address_price_date"],
        )
    return docs


def documents() -> tuple[Doc, ...]:
    """Every document of the search, each with its date."""
    notes = [Doc(n.note_id, n.title, n.source, n.text, NOTES_DATE) for n in NOTES]
    bill = [
        Doc(f"bill-{name}", title, _BILL, text, BILL_NOTES_DATE)
        for name, title, text in _BILL_NOTES
    ]
    return (*notes, *_price_docs(), *bill)


def _cosine(a: Sequence[float], b: Sequence[float]) -> float:
    size = math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(y * y for y in b))
    return sum(x * y for x, y in zip(a, b, strict=True)) / size if size else 0.0


def find(query: str, *, top: int = 5, embed: Embed | None = None) -> list[Doc]:
    """The best documents, best first. ``embed`` turns on the vector search."""
    docs = documents()
    if embed is None:
        return search(query, notes=docs, top=top)  # type: ignore[return-value]
    vectors = embed([query, *(f"{d.title} {d.text}" for d in docs)])
    scores = [_cosine(vectors[0], v) for v in vectors[1:]]
    ranked = sorted(range(len(docs)), key=lambda i: (-scores[i], i))
    return [docs[i] for i in ranked[:top]]


def measure(questions: list[dict[str, str]], *, embed: Embed | None = None) -> dict[str, Any]:
    """How often the right source is first, and how often it is in the first five."""
    missed, first, five = [], 0, 0
    for item in questions:
        found = [d.note_id for d in find(item["question"], top=5, embed=embed)]
        first += found[:1] == [item["source"]]
        if item["source"] in found:
            five += 1
        else:
            missed.append(item["question"])
    return {
        "search": "words" if embed is None else "vectors",
        "questions": len(questions),
        "right_first": first,
        "right_in_first_five": five,
        "missed": missed,
    }
