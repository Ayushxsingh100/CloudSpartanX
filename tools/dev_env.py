"""Generate a local .env file with fresh random passwords for csx-phase6 Compose.

Never overwrites an existing .env file and never prints generated passwords.
"""

from __future__ import annotations

import secrets
import sys
from pathlib import Path


def main() -> int:
    out = Path(".env")
    if out.exists():
        print(".env already exists; leaving it untouched.", file=sys.stderr)
        return 1

    owner_pw = secrets.token_urlsafe(24)
    api_pw = secrets.token_urlsafe(24)
    worker_pw = secrets.token_urlsafe(24)

    content = "\n".join(
        [
            "# Generated locally by tools/dev_env.py — do not commit.",
            f"CSX_DB_OWNER_PASSWORD={owner_pw}",
            f"CSX_DB_API_PASSWORD={api_pw}",
            f"CSX_DB_WORKER_PASSWORD={worker_pw}",
            f"CSX_DB_SENDER_PASSWORD={secrets.token_urlsafe(24)}",
            f"CSX_DB_AI_PASSWORD={secrets.token_urlsafe(24)}",
            "CSX_DB_NAME=cloudspartanx",
            "CSX_CORS_ORIGINS=",
            "CSX_APPROVAL_DAYS=7",
            "CSX_WEBHOOK_URL=",
            f"CSX_WEBHOOK_SECRET={secrets.token_urlsafe(32)}",
            "CSX_WEBHOOK_NAMES=false",
            "CSX_SUPABASE_JWKS_URL=",
            "CSX_SUPABASE_ISSUER=",
            "CSX_SUPABASE_AUDIENCE=",
            "",
        ]
    )
    out.write_text(content, encoding="utf-8")
    print("Wrote .env with fresh random database passwords (values hidden).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
