"""Remember that a ticket is about to be made, before it is made (second day, A-09).

After a crash the other tool may not yet show the ticket in its search. The row says that one may
exist, so no second one is made while the tool catches up.

Revision ID: 0018_ticket_tries
Revises: 0017_lost_approvals
"""

from alembic import op

revision = "0018_ticket_tries"
down_revision = "0017_lost_approvals"
branch_labels = None
depends_on = None

UP_SQL = """
CREATE TABLE connection_ticket_tries (
  connection_id uuid NOT NULL REFERENCES connections(id) ON DELETE CASCADE,
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  finding_id uuid NOT NULL,
  started_at timestamptz NOT NULL,
  PRIMARY KEY (connection_id, finding_id)
);
ALTER TABLE connection_ticket_tries ENABLE ROW LEVEL SECURITY;
CREATE POLICY ticket_tries_sender ON connection_ticket_tries FOR ALL TO csx_sender
  USING (true) WITH CHECK (true);
GRANT SELECT, INSERT, UPDATE, DELETE ON connection_ticket_tries TO csx_sender;
"""


def upgrade() -> None:
    op.execute(UP_SQL)


def downgrade() -> None:
    op.execute("DROP TABLE connection_ticket_tries")
