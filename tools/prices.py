"""Stream-based AWS public price fetcher for us-east-1 (Phase 10B).

NEVER hardcodes prices from memory. Downloads from AWS public pricing endpoints
when invoked explicitly by a human or CI job, keeping only needed SKUs.
"""

from __future__ import annotations

import json
import sys
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

EC2_OFFER_URL = (
    "https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonEC2/current/us-east-1/index.json"
)


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    out_path = Path(args[0]) if args else Path("docs/prices/us-east-1.json")
    try:
        with urllib.request.urlopen(EC2_OFFER_URL, timeout=60) as resp:  # noqa: S310
            data = json.load(resp)
    except Exception as exc:
        print(f"Error fetching AWS prices (all prices remain unknown): {exc}", file=sys.stderr)
        return 1

    pub_date = str(data.get("publicationDate") or datetime.now(UTC).isoformat())
    products = data.get("products") or {}
    terms = (data.get("terms") or {}).get("OnDemand") or {}
    hourly: dict[str, str] = {}

    for sku, prod in products.items():
        attrs = prod.get("attributes") or {}
        if (
            attrs.get("operatingSystem") != "Linux"
            or attrs.get("tenancy") != "Shared"
            or attrs.get("capacitystatus") != "Used"
            or attrs.get("preInstalledSw") != "NA"
        ):
            continue
        itype = str(attrs.get("instanceType") or "")
        if not itype or itype in hourly:
            continue
        sku_terms = terms.get(sku) or {}
        for term in sku_terms.values():
            for dim in (term.get("priceDimensions") or {}).values():
                usd = (dim.get("pricePerUnit") or {}).get("USD")
                if usd:
                    hourly[itype] = str(usd)
                    break
            if itype in hourly:
                break

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(
            {
                "region": "us-east-1",
                "price_date": pub_date,
                "ec2_hourly_usd": dict(sorted(hourly.items())),
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"Wrote {len(hourly)} EC2 prices ({pub_date}) to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
