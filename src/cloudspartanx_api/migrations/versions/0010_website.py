"""Phase 25: budget, read news, own dashboards, notes with history, reports and their plans.

Plain SQL migration. It runs up, down and up again.
"""

from __future__ import annotations

from alembic import op

revision = "0010_website"
down_revision = "0009_connections"
branch_labels = None
depends_on = None

UP_SQL = """
CREATE TABLE project_money (
  project_id uuid PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
  budget_usd numeric(14,2) NULL CHECK (budget_usd >= 0),
  timezone text NOT NULL DEFAULT 'UTC' CHECK (char_length(timezone) BETWEEN 1 AND 64),
  changed_by uuid NULL REFERENCES users(id) ON DELETE SET NULL,
  changed_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE message_reads (
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  message_id text NOT NULL CHECK (char_length(message_id) BETWEEN 1 AND 80),
  read_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, message_id)
);

CREATE TABLE dashboards (
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  tiles jsonb NOT NULL,
  PRIMARY KEY (project_id, user_id)
);

CREATE TABLE notes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  kind text NOT NULL CHECK (kind IN ('finding', 'resource', 'fix')),
  subject text NOT NULL CHECK (char_length(subject) BETWEEN 1 AND 600),
  author_id uuid NULL REFERENCES users(id) ON DELETE SET NULL,
  body text NOT NULL CHECK (char_length(body) BETWEEN 1 AND 2000),
  removed boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX notes_subject_idx ON notes (project_id, kind, subject, created_at);

CREATE TABLE note_versions (
  seq bigserial PRIMARY KEY,
  note_id uuid NOT NULL REFERENCES notes(id) ON DELETE CASCADE,
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  body text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX note_versions_note_idx ON note_versions (note_id, seq);
CREATE OR REPLACE FUNCTION csx_forbid_note_history_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'the history of a note is append-only';
END;
$$;
CREATE TRIGGER note_versions_no_update BEFORE UPDATE ON note_versions
  FOR EACH ROW EXECUTE FUNCTION csx_forbid_note_history_change();

CREATE TABLE report_plans (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  every text NOT NULL CHECK (every IN ('weekly', 'monthly')),
  timezone text NOT NULL CHECK (char_length(timezone) BETWEEN 1 AND 64),
  created_by uuid NULL REFERENCES users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

-- A made report stays when its plan is removed.
CREATE TABLE reports (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  plan_id uuid NOT NULL,
  every text NOT NULL,
  timezone text NOT NULL,
  period_start timestamptz NOT NULL,
  period_end timestamptz NOT NULL,
  payload jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (plan_id, period_start)
);
CREATE INDEX reports_project_idx ON reports (project_id, period_start DESC);

ALTER TABLE project_money ENABLE ROW LEVEL SECURITY;
ALTER TABLE message_reads ENABLE ROW LEVEL SECURITY;
ALTER TABLE dashboards ENABLE ROW LEVEL SECURITY;
ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE note_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE report_plans ENABLE ROW LEVEL SECURITY;
ALTER TABLE reports ENABLE ROW LEVEL SECURITY;

CREATE POLICY money_api_select ON project_money FOR SELECT TO csx_api
  USING (csx_is_member(project_id));
CREATE POLICY money_api_insert ON project_money FOR INSERT TO csx_api
  WITH CHECK (csx_can(project_id, 'admin') AND changed_by = csx_current_user_id());
CREATE POLICY money_api_update ON project_money FOR UPDATE TO csx_api
  USING (csx_can(project_id, 'admin'))
  WITH CHECK (csx_can(project_id, 'admin') AND changed_by = csx_current_user_id());

CREATE POLICY message_reads_api ON message_reads FOR ALL TO csx_api
  USING (user_id = csx_current_user_id() AND csx_is_member(project_id))
  WITH CHECK (user_id = csx_current_user_id() AND csx_is_member(project_id));

CREATE POLICY dashboards_api ON dashboards FOR ALL TO csx_api
  USING (user_id = csx_current_user_id() AND csx_is_member(project_id))
  WITH CHECK (user_id = csx_current_user_id() AND csx_is_member(project_id));

CREATE POLICY notes_api_select ON notes FOR SELECT TO csx_api USING (csx_is_member(project_id));
CREATE POLICY notes_api_insert ON notes FOR INSERT TO csx_api
  WITH CHECK (csx_is_member(project_id) AND author_id = csx_current_user_id());
CREATE POLICY notes_api_update ON notes FOR UPDATE TO csx_api
  USING (csx_is_member(project_id) AND author_id = csx_current_user_id())
  WITH CHECK (csx_is_member(project_id) AND author_id = csx_current_user_id());

CREATE POLICY note_versions_api_select ON note_versions FOR SELECT TO csx_api
  USING (csx_is_member(project_id));
CREATE POLICY note_versions_api_insert ON note_versions FOR INSERT TO csx_api
  WITH CHECK (csx_is_member(project_id) AND EXISTS (
    SELECT 1 FROM notes n WHERE n.id = note_id AND n.project_id = note_versions.project_id
      AND n.author_id = csx_current_user_id()));

CREATE POLICY report_plans_api_select ON report_plans FOR SELECT TO csx_api
  USING (csx_is_member(project_id));
CREATE POLICY report_plans_api_insert ON report_plans FOR INSERT TO csx_api
  WITH CHECK (csx_can(project_id, 'write_ops') AND created_by = csx_current_user_id());
CREATE POLICY report_plans_api_delete ON report_plans FOR DELETE TO csx_api
  USING (csx_can(project_id, 'write_ops'));
CREATE POLICY report_plans_worker_select ON report_plans FOR SELECT TO csx_worker USING (true);
CREATE POLICY reports_api_select ON reports FOR SELECT TO csx_api
  USING (csx_is_member(project_id));
CREATE POLICY reports_worker_select ON reports FOR SELECT TO csx_worker USING (true);
CREATE POLICY reports_worker_insert ON reports FOR INSERT TO csx_worker WITH CHECK (true);

CREATE POLICY snapshots_worker_report ON snapshots FOR SELECT TO csx_worker USING (true);
CREATE POLICY findings_worker_report ON findings FOR SELECT TO csx_worker USING (true);
CREATE POLICY finding_events_worker_report ON finding_events FOR SELECT TO csx_worker
  USING (true);
CREATE POLICY fixes_worker_report ON fixes FOR SELECT TO csx_worker USING (true);

-- The page of a finding shows its tickets to everyone who may read the project.
CREATE POLICY tickets_api_select ON connection_tickets FOR SELECT TO csx_api
  USING (csx_can(project_id, 'read'));
GRANT SELECT ON connection_tickets TO csx_api;

GRANT SELECT, INSERT, UPDATE ON project_money, notes TO csx_api;
GRANT SELECT, INSERT, UPDATE, DELETE ON message_reads, dashboards TO csx_api;
GRANT SELECT, INSERT ON note_versions TO csx_api;
GRANT USAGE ON SEQUENCE note_versions_seq_seq TO csx_api;
GRANT SELECT, INSERT, DELETE ON report_plans TO csx_api;
GRANT SELECT ON reports TO csx_api;
GRANT SELECT ON report_plans TO csx_worker;
GRANT SELECT, INSERT ON reports TO csx_worker;
GRANT SELECT ON snapshots, findings, finding_events, fixes TO csx_worker;
"""

DOWN_SQL = """
DROP POLICY tickets_api_select ON connection_tickets;
REVOKE SELECT ON connection_tickets FROM csx_api;
DROP POLICY snapshots_worker_report ON snapshots;
DROP POLICY findings_worker_report ON findings;
DROP POLICY finding_events_worker_report ON finding_events;
DROP POLICY fixes_worker_report ON fixes;
REVOKE SELECT ON snapshots, findings, finding_events, fixes FROM csx_worker;
DROP TABLE reports, report_plans, note_versions, notes, dashboards, message_reads, project_money;
DROP FUNCTION csx_forbid_note_history_change();
"""


def upgrade() -> None:
    op.get_bind().exec_driver_sql(UP_SQL)


def downgrade() -> None:
    op.get_bind().exec_driver_sql(DOWN_SQL)
