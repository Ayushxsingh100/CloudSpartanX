"""One switch that holds all outgoing messages (second day, B-09).

A row in the table means: stopped. The sender reads it before each message. The messages stay where
they are, waiting, and go out when the row is gone. A sender of the version before does not read it.

Revision ID: 0020_outgoing_stop
Revises: 0019_who_shares
"""

from alembic import op

revision = "0020_outgoing_stop"
down_revision = "0019_who_shares"
branch_labels = None
depends_on = None

UP_SQL = """
CREATE TABLE outgoing_stop (
  one boolean PRIMARY KEY DEFAULT true CHECK (one),
  since timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE outgoing_stop ENABLE ROW LEVEL SECURITY;
CREATE POLICY outgoing_stop_read ON outgoing_stop FOR SELECT TO csx_api, csx_sender USING (true);
GRANT SELECT ON outgoing_stop TO csx_api, csx_sender;
"""

DOWN_SQL = """
DROP TABLE outgoing_stop;
"""


def upgrade() -> None:
    op.execute(UP_SQL)


def downgrade() -> None:
    op.execute(DOWN_SQL)
