"""Limits of AI that the Administrator of a project sets (second day, A-04).

They can only be stricter than the limits of the server. The task '*' is the whole project.

Revision ID: 0015_ai_limits
Revises: 0014_organisation_people
"""

from alembic import op

revision = "0015_ai_limits"
down_revision = "0014_organisation_people"
branch_labels = None
depends_on = None

UP_SQL = """
CREATE TABLE ai_limits (
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  task text NOT NULL CHECK (char_length(task) BETWEEN 1 AND 40),
  requests_per_day integer NULL CHECK (requests_per_day >= 0),
  tokens_per_day integer NULL CHECK (tokens_per_day >= 0),
  usd_per_day numeric(12, 4) NULL CHECK (usd_per_day >= 0),
  changed_by uuid NULL REFERENCES users(id) ON DELETE SET NULL,
  changed_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (project_id, task)
);
ALTER TABLE ai_limits ENABLE ROW LEVEL SECURITY;
CREATE POLICY ai_limits_api_select ON ai_limits FOR SELECT TO csx_api
  USING (csx_is_member(project_id));
CREATE POLICY ai_limits_api_write ON ai_limits FOR ALL TO csx_api
  USING (csx_has_role(project_id, '{owner}'))
  WITH CHECK (csx_has_role(project_id, '{owner}') AND changed_by = csx_current_user_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON ai_limits TO csx_api;
"""


def upgrade() -> None:
    op.execute(UP_SQL)


def downgrade() -> None:
    op.execute("DROP TABLE ai_limits")
