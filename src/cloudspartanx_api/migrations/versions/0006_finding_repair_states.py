"""Phase 17: the finding states "acknowledged" and "in_repair"."""

from __future__ import annotations

from alembic import op

revision = "0006_finding_repair_states"
down_revision = "0005_fixes_and_outbox"
branch_labels = None
depends_on = None

UP_SQL = """
ALTER TABLE findings DROP CONSTRAINT findings_state_check;
ALTER TABLE findings ADD CONSTRAINT findings_state_check
  CHECK (state IN ('open', 'fixed', 'reopened', 'suppressed', 'closed',
                   'acknowledged', 'in_repair'));
"""

# Both are still problems, so they go back to "open". The history of each finding stays.
DOWN_SQL = """
UPDATE findings SET state = 'open' WHERE state IN ('acknowledged', 'in_repair');
ALTER TABLE findings DROP CONSTRAINT findings_state_check;
ALTER TABLE findings ADD CONSTRAINT findings_state_check
  CHECK (state IN ('open', 'fixed', 'reopened', 'suppressed', 'closed'));
"""


def upgrade() -> None:
    op.get_bind().exec_driver_sql(UP_SQL)


def downgrade() -> None:
    op.get_bind().exec_driver_sql(DOWN_SQL)
