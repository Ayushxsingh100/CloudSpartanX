"""When changes were asked for, so that the proof of a fix can show the step (second day, A-06).

A change asked for before this version keeps no time, and the proof line does not show it.

Revision ID: 0016_changes_time
Revises: 0015_ai_limits
"""

from alembic import op

revision = "0016_changes_time"
down_revision = "0015_ai_limits"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE fixes ADD COLUMN changes_at timestamptz NULL")


def downgrade() -> None:
    op.execute("ALTER TABLE fixes DROP COLUMN changes_at")
