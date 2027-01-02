"""A snapshot says which cloud it is from (second day, C-01).

Every snapshot that is there already is one of AWS, and so is one that names no cloud.

Revision ID: 0021_snapshot_cloud
Revises: 0020_outgoing_stop
"""

from alembic import op

revision = "0021_snapshot_cloud"
down_revision = "0020_outgoing_stop"
branch_labels = None
depends_on = None

UP_SQL = """
ALTER TABLE snapshots ADD COLUMN cloud text NOT NULL DEFAULT 'aws'
  CHECK (cloud ~ '^[a-z]{2,10}$');
"""

DOWN_SQL = """
ALTER TABLE snapshots DROP COLUMN cloud;
"""


def upgrade() -> None:
    op.execute(UP_SQL)


def downgrade() -> None:
    op.execute(DOWN_SQL)
