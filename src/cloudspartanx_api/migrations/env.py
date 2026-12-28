"""Alembic environment reading CSX_MIGRATION_DATABASE_URL (owner role only)."""

from __future__ import annotations

import os

from alembic import context
from sqlalchemy import create_engine


def _db_url() -> str:
    url = os.environ.get("CSX_MIGRATION_DATABASE_URL", "").strip()
    if not url:
        raise RuntimeError("CSX_MIGRATION_DATABASE_URL is required for migrations")
    if url.startswith("postgresql://"):
        return "postgresql+psycopg://" + url[len("postgresql://") :]
    return url


def run_migrations_offline() -> None:
    context.configure(url=_db_url(), literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    engine = create_engine(_db_url())
    with engine.connect() as connection:
        context.configure(connection=connection)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
