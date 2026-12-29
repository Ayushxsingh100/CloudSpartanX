"""Phase 9: saved guard rules, and the state "closed" for findings of a rule that is off."""

from __future__ import annotations

from alembic import op

revision = "0004_guard_rules"
down_revision = "0003_finding_events_cascade"
branch_labels = None
depends_on = None

UP_SQL = """
CREATE TABLE guard_rules (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  words text NOT NULL CHECK (char_length(words) BETWEEN 1 AND 400),
  template text NOT NULL CHECK (char_length(template) BETWEEN 1 AND 64),
  params jsonb NOT NULL,
  policy jsonb NOT NULL,
  policy_hash text NOT NULL CHECK (char_length(policy_hash) = 64),
  plain text NOT NULL,
  severity text NOT NULL CHECK (severity IN ('Critical', 'High', 'Medium', 'Low')),
  state text NOT NULL DEFAULT 'verified' CHECK (state IN ('verified', 'on', 'off')),
  version integer NOT NULL DEFAULT 1 CHECK (version >= 1),
  last_result jsonb NULL,
  created_by uuid NULL REFERENCES users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX guard_rules_project_idx ON guard_rules (project_id, created_at, id);

ALTER TABLE guard_rules ENABLE ROW LEVEL SECURITY;
CREATE POLICY guard_rules_api_select ON guard_rules FOR SELECT TO csx_api
  USING (csx_is_member(project_id));
CREATE POLICY guard_rules_api_insert ON guard_rules FOR INSERT TO csx_api
  WITH CHECK (csx_has_role(project_id, '{owner,approver}'));
CREATE POLICY guard_rules_api_update ON guard_rules FOR UPDATE TO csx_api
  USING (csx_has_role(project_id, '{owner,approver}'))
  WITH CHECK (csx_has_role(project_id, '{owner,approver}'));
CREATE POLICY guard_rules_api_delete ON guard_rules FOR DELETE TO csx_api
  USING (csx_has_role(project_id, '{owner,approver}'));
GRANT SELECT, INSERT, UPDATE, DELETE ON guard_rules TO csx_api;

ALTER TABLE findings DROP CONSTRAINT findings_state_check;
ALTER TABLE findings ADD CONSTRAINT findings_state_check
  CHECK (state IN ('open', 'fixed', 'reopened', 'suppressed', 'closed'));
"""

DOWN_SQL = """
DELETE FROM findings WHERE starts_with(rule, 'GUARD_RULE:');
ALTER TABLE findings DROP CONSTRAINT findings_state_check;
ALTER TABLE findings ADD CONSTRAINT findings_state_check
  CHECK (state IN ('open', 'fixed', 'reopened', 'suppressed'));
DROP TABLE guard_rules;
"""


def upgrade() -> None:
    op.get_bind().exec_driver_sql(UP_SQL)


def downgrade() -> None:
    op.get_bind().exec_driver_sql(DOWN_SQL)
