"""Phase 7 inventory snapshots, resources, findings, lifecycle events, and suppressions.

Plain SQL migration — runs cleanly up, down, and up again.
No percent characters anywhere in SQL so psycopg executes safely.
"""

from __future__ import annotations

from alembic import op

revision = "0002_phase7_inventory"
down_revision = "0001_initial"
branch_labels = None
depends_on = None

UP_SQL = """
CREATE TABLE snapshots (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  account_hash text NOT NULL CHECK (char_length(account_hash) BETWEEN 16 AND 128),
  account_last4 text NOT NULL CHECK (char_length(account_last4) = 4),
  region text NOT NULL CHECK (char_length(region) BETWEEN 1 AND 64),
  captured_at timestamptz NOT NULL,
  is_complete boolean NOT NULL DEFAULT false,
  coverage jsonb NOT NULL,
  not_checked jsonb NOT NULL DEFAULT '[]'::jsonb,
  payload jsonb NOT NULL,
  created_by uuid NULL REFERENCES users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX snapshots_project_captured_idx
  ON snapshots (project_id, captured_at DESC, id DESC);

CREATE TABLE resources (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  snapshot_id uuid NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
  resource_key text NULL,
  service text NOT NULL CHECK (char_length(service) BETWEEN 1 AND 64),
  resource_type text NOT NULL CHECK (char_length(resource_type) BETWEEN 1 AND 64),
  aws_id text NOT NULL,
  region text NOT NULL,
  name text NOT NULL DEFAULT '',
  read_name text NOT NULL DEFAULT '',
  attributes jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX resources_project_key_idx ON resources (project_id, resource_key);
CREATE INDEX resources_snapshot_idx ON resources (snapshot_id);

CREATE TABLE findings (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  fingerprint text NOT NULL CHECK (char_length(fingerprint) = 64),
  resource_key text NOT NULL,
  rule text NOT NULL CHECK (char_length(rule) BETWEEN 1 AND 120),
  cause text NOT NULL CHECK (char_length(cause) <= 500),
  severity text NOT NULL CHECK (char_length(severity) BETWEEN 1 AND 32),
  state text NOT NULL CHECK (state IN ('open', 'fixed', 'reopened', 'suppressed')),
  risk_score integer NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
  risk_at_least boolean NOT NULL DEFAULT false,
  risk_details jsonb NOT NULL DEFAULT '{}'::jsonb,
  required_reads jsonb NOT NULL DEFAULT '[]'::jsonb,
  first_seen_at timestamptz NOT NULL,
  last_seen_at timestamptz NOT NULL,
  last_scan_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (project_id, fingerprint)
);
CREATE INDEX findings_project_state_idx ON findings (project_id, state, risk_score DESC);

CREATE TABLE finding_events (
  seq bigserial PRIMARY KEY,
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  finding_id uuid NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  event_type text NOT NULL CHECK (char_length(event_type) BETWEEN 1 AND 64),
  from_state text NULL,
  to_state text NOT NULL,
  reason text NOT NULL DEFAULT '',
  actor_id uuid NULL REFERENCES users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX finding_events_finding_idx ON finding_events (finding_id, seq ASC);

CREATE OR REPLACE FUNCTION forbid_finding_event_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'finding_events is append-only';
END;
$$;

CREATE TRIGGER finding_events_no_update_delete
  BEFORE UPDATE OR DELETE ON finding_events
  FOR EACH ROW EXECUTE FUNCTION forbid_finding_event_mutation();

CREATE TABLE suppressions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  finding_id uuid NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  reason text NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 500),
  expires_at timestamptz NOT NULL,
  ended_at timestamptz NULL,
  created_by uuid NULL REFERENCES users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX suppressions_finding_active_idx
  ON suppressions (finding_id) WHERE ended_at IS NULL;

-- Row level security
ALTER TABLE snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE resources ENABLE ROW LEVEL SECURITY;
ALTER TABLE findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE finding_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE suppressions ENABLE ROW LEVEL SECURITY;

CREATE POLICY snapshots_api_select ON snapshots FOR SELECT TO csx_api
  USING (csx_is_member(project_id));
CREATE POLICY snapshots_api_insert ON snapshots FOR INSERT TO csx_api
  WITH CHECK (csx_has_role(project_id, '{owner,approver}'));
CREATE POLICY snapshots_api_delete ON snapshots FOR DELETE TO csx_api
  USING (csx_has_role(project_id, '{owner,approver}'));

CREATE POLICY resources_api_select ON resources FOR SELECT TO csx_api
  USING (csx_is_member(project_id));
CREATE POLICY resources_api_insert ON resources FOR INSERT TO csx_api
  WITH CHECK (csx_has_role(project_id, '{owner,approver}'));
CREATE POLICY resources_api_delete ON resources FOR DELETE TO csx_api
  USING (csx_has_role(project_id, '{owner,approver}'));

CREATE POLICY findings_api_select ON findings FOR SELECT TO csx_api
  USING (csx_is_member(project_id));
CREATE POLICY findings_api_insert ON findings FOR INSERT TO csx_api
  WITH CHECK (csx_has_role(project_id, '{owner,approver}'));
CREATE POLICY findings_api_update ON findings FOR UPDATE TO csx_api
  USING (csx_has_role(project_id, '{owner,approver}'))
  WITH CHECK (csx_has_role(project_id, '{owner,approver}'));

CREATE POLICY finding_events_api_select ON finding_events FOR SELECT TO csx_api
  USING (csx_is_member(project_id));
CREATE POLICY finding_events_api_insert ON finding_events FOR INSERT TO csx_api
  WITH CHECK (csx_has_role(project_id, '{owner,approver}'));

CREATE POLICY suppressions_api_select ON suppressions FOR SELECT TO csx_api
  USING (csx_is_member(project_id));
CREATE POLICY suppressions_api_insert ON suppressions FOR INSERT TO csx_api
  WITH CHECK (csx_has_role(project_id, '{owner,approver}'));
CREATE POLICY suppressions_api_update ON suppressions FOR UPDATE TO csx_api
  USING (csx_has_role(project_id, '{owner,approver}'))
  WITH CHECK (csx_has_role(project_id, '{owner,approver}'));

-- Least-privilege grants
GRANT SELECT, INSERT, DELETE ON snapshots, resources TO csx_api;
GRANT SELECT, INSERT, UPDATE ON findings, suppressions TO csx_api;
GRANT SELECT, INSERT ON finding_events TO csx_api;
GRANT USAGE, SELECT ON SEQUENCE finding_events_seq_seq TO csx_api;
"""

DOWN_SQL = """
DROP TABLE IF EXISTS suppressions;
DROP TRIGGER IF EXISTS finding_events_no_update_delete ON finding_events;
DROP FUNCTION IF EXISTS forbid_finding_event_mutation();
DROP TABLE IF EXISTS finding_events;
DROP TABLE IF EXISTS findings;
DROP TABLE IF EXISTS resources;
DROP TABLE IF EXISTS snapshots;
"""


def upgrade() -> None:
    op.get_bind().exec_driver_sql(UP_SQL)


def downgrade() -> None:
    op.get_bind().exec_driver_sql(DOWN_SQL)
