"""A job remembers how often its worker stopped in the middle of it (Phase 27).

Revision ID: 0012_lost_workers
Revises: 0011_watching
"""

from alembic import op

revision = "0012_lost_workers"
down_revision = "0011_watching"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE jobs ADD COLUMN lost integer NOT NULL DEFAULT 0 CHECK (lost >= 0)")


def downgrade() -> None:
    op.execute("ALTER TABLE jobs DROP COLUMN lost")
