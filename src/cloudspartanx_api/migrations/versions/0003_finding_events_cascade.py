"""Let a deleted project or user take its finding events along.

A direct UPDATE or DELETE stays forbidden. Only the database's own foreign key
actions (depth above 1) may remove events or clear their actor.
"""

from __future__ import annotations

from alembic import op

revision = "0003_finding_events_cascade"
down_revision = "0002_phase7_inventory"
branch_labels = None
depends_on = None

UP_SQL = """
CREATE OR REPLACE FUNCTION forbid_finding_event_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF pg_trigger_depth() > 1 THEN
    IF TG_OP = 'DELETE' THEN
      RETURN OLD;
    END IF;
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'finding_events is append-only';
END;
$$;
"""

DOWN_SQL = """
CREATE OR REPLACE FUNCTION forbid_finding_event_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'finding_events is append-only';
END;
$$;
"""


def upgrade() -> None:
    op.get_bind().exec_driver_sql(UP_SQL)


def downgrade() -> None:
    op.get_bind().exec_driver_sql(DOWN_SQL)
