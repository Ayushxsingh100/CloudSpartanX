"""Connections of a project to other tools, their deliveries and findings of other tools.

Revision ID: 0009_connections
Revises: 0008_teams_and_approvals
"""

from alembic import op

revision = "0009_connections"
down_revision = "0008_teams_and_approvals"
branch_labels = None
depends_on = None

UP_SQL = """
CREATE TABLE connections (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  kind text NOT NULL CHECK (kind IN ('slack', 'jira', 'github_issues', 'webhook', 'siem',
                                     'github_events', 'findings_import')),
  name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
  config jsonb NOT NULL DEFAULT '{}'::jsonb,
  news text[] NOT NULL DEFAULT '{}',
  min_severity text NULL CHECK (min_severity IN ('Low', 'Medium', 'High', 'Critical')),
  environments text[] NOT NULL DEFAULT '{}',
  send_names boolean NOT NULL DEFAULT false,
  status text NOT NULL DEFAULT 'needs_secret'
    CHECK (status IN ('needs_secret', 'not_tested', 'works', 'broken')),
  reason text NOT NULL DEFAULT '' CHECK (char_length(reason) <= 200),
  paused boolean NOT NULL DEFAULT false,
  removed_at timestamptz NULL,
  test_wanted_at timestamptz NULL,
  tested_at timestamptz NULL,
  test_passed boolean NULL,
  not_before timestamptz NULL,
  last_success_at timestamptz NULL,
  last_failure_at timestamptz NULL,
  scan_wanted_at timestamptz NULL,
  created_by uuid NULL REFERENCES users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX connections_project_idx ON connections (project_id);

CREATE TABLE connection_deliveries (
  seq bigserial PRIMARY KEY,
  id uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE,
  connection_id uuid NOT NULL REFERENCES connections(id) ON DELETE CASCADE,
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  event_key text NOT NULL,
  news text NOT NULL,
  severity text NULL,
  environment text NULL,
  payload jsonb NOT NULL,
  names jsonb NOT NULL DEFAULT '[]'::jsonb,
  status text NOT NULL DEFAULT 'waiting'
    CHECK (status IN ('waiting', 'sent', 'failed', 'skipped')),
  attempts integer NOT NULL DEFAULT 0,
  next_try_at timestamptz NOT NULL DEFAULT now(),
  error text NOT NULL DEFAULT '' CHECK (char_length(error) <= 200),
  sent_at timestamptz NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (connection_id, event_key)
);
CREATE INDEX connection_deliveries_waiting_idx ON connection_deliveries (connection_id, seq)
  WHERE status = 'waiting';

CREATE TABLE connection_tickets (
  connection_id uuid NOT NULL REFERENCES connections(id) ON DELETE CASCADE,
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  finding_id uuid NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  external_id text NOT NULL,
  url text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (connection_id, finding_id)
);

-- What GitHub sent, as it came. The API cannot check it: only the sender reads the secret.
CREATE TABLE github_inbox (
  seq bigserial PRIMARY KEY,
  connection_id uuid NOT NULL REFERENCES connections(id) ON DELETE CASCADE,
  delivery_id text NOT NULL,
  event text NOT NULL,
  signature text NOT NULL,
  body bytea NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE github_deliveries (
  connection_id uuid NOT NULL REFERENCES connections(id) ON DELETE CASCADE,
  delivery_id text NOT NULL,
  body_hash text NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (connection_id, delivery_id),
  UNIQUE (connection_id, body_hash)
);

-- Findings of other tools. They are kept apart from our own and never make a Pass.
CREATE TABLE external_findings (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  tool text NOT NULL CHECK (char_length(tool) BETWEEN 1 AND 100),
  key text NOT NULL,
  rule text NOT NULL,
  title text NOT NULL,
  severity text NOT NULL CHECK (severity IN ('Critical', 'High', 'Medium', 'Low', 'Unknown')),
  location text NOT NULL,
  state text NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'solved')),
  first_seen_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (project_id, tool, key)
);

CREATE OR REPLACE FUNCTION csx_severity_rank(p text) RETURNS integer
LANGUAGE sql IMMUTABLE AS $$
  SELECT array_position(ARRAY['Low', 'Medium', 'High', 'Critical'], p);
$$;

-- One delivery for every connection that wants this news. Something unknown is never filtered out.
CREATE OR REPLACE FUNCTION csx_fan_out(p_project uuid, p_key text, p_news text, p_severity text,
  p_environment text, p_payload jsonb, p_names jsonb, p_kinds text[]) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
  INSERT INTO connection_deliveries
    (connection_id, project_id, event_key, news, severity, environment, payload, names)
  SELECT c.id, p_project, p_key, p_news, p_severity, p_environment, p_payload, p_names
  FROM connections c
  WHERE c.project_id = p_project AND c.removed_at IS NULL AND c.kind = ANY (p_kinds)
    AND (cardinality(c.news) = 0 OR p_news = ANY (c.news))
    AND (c.min_severity IS NULL OR p_severity IS NULL
         OR coalesce(csx_severity_rank(p_severity), 4) >= csx_severity_rank(c.min_severity))
    AND (cardinality(c.environments) = 0 OR p_environment IS NULL
         OR p_environment = ANY (c.environments))
  ON CONFLICT (connection_id, event_key) DO NOTHING;
$$;

CREATE OR REPLACE FUNCTION csx_fan_out_message() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_environment text;
BEGIN
  IF NEW.payload ? 'fix_id' THEN
    SELECT environment INTO v_environment FROM fixes WHERE id = (NEW.payload ->> 'fix_id')::uuid;
  END IF;
  PERFORM csx_fan_out(NEW.project_id, 'message:' || NEW.id, NEW.kind,
    NEW.payload ->> 'highest_severity', v_environment, NEW.payload, NEW.names,
    '{slack,webhook,siem}');
  RETURN NEW;
END;
$$;
CREATE TRIGGER outbox_fan_out AFTER INSERT ON outbox_events
  FOR EACH ROW EXECUTE FUNCTION csx_fan_out_message();

CREATE OR REPLACE FUNCTION csx_fan_out_finding() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v record;
  v_news text;
  v_environment text;
BEGIN
  v_news := CASE
    WHEN NEW.from_state IS NOT DISTINCT FROM NEW.to_state AND NEW.event_type <> 'opened'
      THEN NULL
    WHEN NEW.event_type = 'opened' THEN 'problem.new'
    WHEN NEW.to_state = 'reopened' THEN 'problem.returned'
    WHEN NEW.to_state = 'fixed' THEN 'problem.solved'
  END;
  IF v_news IS NULL THEN RETURN NEW; END IF;
  SELECT resource_key, rule, cause, severity INTO v FROM findings WHERE id = NEW.finding_id;
  SELECT environment INTO v_environment FROM account_environments
    WHERE project_id = NEW.project_id AND account_hash = split_part(v.resource_key, ':', 2);
  v_environment := coalesce(v_environment, 'production');
  PERFORM csx_fan_out(NEW.project_id, 'finding:' || NEW.seq, v_news, v.severity, v_environment,
    jsonb_build_object('finding_id', NEW.finding_id, 'rule', v.rule, 'cause', v.cause,
      'severity', v.severity, 'environment', v_environment),
    jsonb_build_array(v.resource_key), '{slack,jira,github_issues,webhook,siem}');
  RETURN NEW;
END;
$$;
CREATE TRIGGER finding_events_fan_out AFTER INSERT ON finding_events
  FOR EACH ROW EXECUTE FUNCTION csx_fan_out_finding();

CREATE OR REPLACE FUNCTION csx_fan_out_audit() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
  IF NEW.project_id IS NOT NULL THEN
    PERFORM csx_fan_out(NEW.project_id, 'audit:' || NEW.id, 'audit', NULL, NULL,
      jsonb_build_object('audit_id', NEW.id, 'actor_id', NEW.actor_id, 'action', NEW.action,
        'target_id', NEW.target_id, 'at', NEW.created_at, 'event_hash', NEW.event_hash),
      '[]'::jsonb, '{siem}');
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER audit_events_fan_out AFTER INSERT ON audit_events
  FOR EACH ROW EXECUTE FUNCTION csx_fan_out_audit();

-- What a signed message of GitHub may do, and nothing more: note that a known fix is merged,
-- or wish for a new scan. It can never approve, change a rule or start a fix.
CREATE OR REPLACE FUNCTION csx_hook_receive(p_connection uuid, p_delivery text, p_event text,
  p_signature text, p_body bytea) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
  INSERT INTO github_inbox (connection_id, delivery_id, event, signature, body)
  SELECT c.id, p_delivery, p_event, p_signature, p_body FROM connections c
  WHERE c.id = p_connection AND c.kind = 'github_events' AND c.removed_at IS NULL
    AND (SELECT count(*) FROM github_inbox i WHERE i.connection_id = c.id) < 100;
$$;
CREATE OR REPLACE FUNCTION csx_hook_merged(p_connection uuid, p_url text) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v record;
  v_count integer := 0;
BEGIN
  FOR v IN SELECT x.id, x.project_id, x.finding_id FROM fixes x
    JOIN connections c ON c.project_id = x.project_id
    WHERE c.id = p_connection AND c.kind = 'github_events' AND c.removed_at IS NULL
      AND x.pr_url = p_url AND p_url <> '' AND x.merged_at IS NULL
      AND x.state IN ('waiting', 'approved') FOR UPDATE OF x LOOP
    UPDATE fixes SET merged_at = now(), trust_note = CASE WHEN v.finding_id IS NULL
      THEN 'no finding to prove' ELSE 'waiting for a complete scan' END WHERE id = v.id;
    PERFORM csx_append_audit(v.project_id, NULL, 'fix.merged_by_github', v.id::text);
    v_count := v_count + 1;
  END LOOP;
  RETURN v_count;
END;
$$;
CREATE OR REPLACE FUNCTION csx_hook_push(p_connection uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_project uuid;
BEGIN
  UPDATE connections SET scan_wanted_at = now()
    WHERE id = p_connection AND kind = 'github_events' AND removed_at IS NULL
    RETURNING project_id INTO v_project;
  IF v_project IS NOT NULL THEN
    PERFORM csx_append_audit(v_project, NULL, 'scan.wished_by_github', p_connection::text);
  END IF;
END;
$$;

REVOKE EXECUTE ON FUNCTION csx_fan_out(uuid, text, text, text, text, jsonb, jsonb, text[]),
  csx_hook_receive(uuid, text, text, text, bytea), csx_hook_merged(uuid, text),
  csx_hook_push(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION csx_hook_receive(uuid, text, text, text, bytea) TO csx_api;

ALTER TABLE connections ENABLE ROW LEVEL SECURITY;
ALTER TABLE connection_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE connection_tickets ENABLE ROW LEVEL SECURITY;
ALTER TABLE github_inbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE github_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE external_findings ENABLE ROW LEVEL SECURITY;

CREATE POLICY connections_api_select ON connections FOR SELECT TO csx_api
  USING (csx_can(project_id, 'read'));
CREATE POLICY connections_api_insert ON connections FOR INSERT TO csx_api
  WITH CHECK (csx_can(project_id, 'admin'));
CREATE POLICY connections_api_update ON connections FOR UPDATE TO csx_api
  USING (csx_can(project_id, 'admin')) WITH CHECK (csx_can(project_id, 'admin'));
CREATE POLICY deliveries_api_select ON connection_deliveries FOR SELECT TO csx_api
  USING (csx_can(project_id, 'admin'));
CREATE POLICY deliveries_api_update ON connection_deliveries FOR UPDATE TO csx_api
  USING (csx_can(project_id, 'admin')) WITH CHECK (csx_can(project_id, 'admin'));
CREATE POLICY external_api_select ON external_findings FOR SELECT TO csx_api
  USING (csx_can(project_id, 'read'));
CREATE POLICY external_api_insert ON external_findings FOR INSERT TO csx_api
  WITH CHECK (csx_can(project_id, 'write_ops'));
CREATE POLICY external_api_update ON external_findings FOR UPDATE TO csx_api
  USING (csx_can(project_id, 'write_ops')) WITH CHECK (csx_can(project_id, 'write_ops'));
GRANT SELECT, INSERT ON connections TO csx_api;
GRANT UPDATE (name, config, news, min_severity, environments, send_names, status, reason, paused,
  removed_at, test_wanted_at, not_before, updated_at) ON connections TO csx_api;
GRANT SELECT ON connection_deliveries TO csx_api;
GRANT UPDATE (status, attempts, next_try_at, error) ON connection_deliveries TO csx_api;
GRANT SELECT, INSERT ON external_findings TO csx_api;
GRANT UPDATE (title, severity, rule, location, state, last_seen_at) ON external_findings TO csx_api;

CREATE POLICY connections_sender_select ON connections FOR SELECT TO csx_sender USING (true);
CREATE POLICY connections_sender_update ON connections FOR UPDATE TO csx_sender
  USING (true) WITH CHECK (true);
CREATE POLICY deliveries_sender_select ON connection_deliveries FOR SELECT TO csx_sender
  USING (true);
CREATE POLICY deliveries_sender_update ON connection_deliveries FOR UPDATE TO csx_sender
  USING (true) WITH CHECK (true);
CREATE POLICY tickets_sender ON connection_tickets FOR ALL TO csx_sender
  USING (true) WITH CHECK (true);
CREATE POLICY inbox_sender ON github_inbox FOR ALL TO csx_sender USING (true) WITH CHECK (true);
CREATE POLICY github_sender ON github_deliveries FOR ALL TO csx_sender
  USING (true) WITH CHECK (true);
GRANT SELECT ON connections TO csx_sender;
GRANT UPDATE (status, reason, paused, test_wanted_at, tested_at, test_passed, not_before,
  last_success_at, last_failure_at) ON connections TO csx_sender;
GRANT SELECT ON connection_deliveries TO csx_sender;
GRANT UPDATE (status, attempts, next_try_at, error, sent_at) ON connection_deliveries
  TO csx_sender;
GRANT SELECT, INSERT ON connection_tickets, github_deliveries TO csx_sender;
GRANT SELECT, DELETE ON github_inbox TO csx_sender;
GRANT EXECUTE ON FUNCTION csx_hook_merged(uuid, text), csx_hook_push(uuid) TO csx_sender;

CREATE POLICY deliveries_worker_select ON connection_deliveries FOR SELECT TO csx_worker
  USING (status IN ('sent', 'skipped') AND created_at < now() - interval '7 days');
CREATE POLICY deliveries_worker_delete ON connection_deliveries FOR DELETE TO csx_worker
  USING (status IN ('sent', 'skipped') AND created_at < now() - interval '7 days');
GRANT SELECT, DELETE ON connection_deliveries TO csx_worker;
"""

DOWN_SQL = """
DROP TRIGGER outbox_fan_out ON outbox_events;
DROP TRIGGER finding_events_fan_out ON finding_events;
DROP TRIGGER audit_events_fan_out ON audit_events;
DROP FUNCTION csx_fan_out_message();
DROP FUNCTION csx_fan_out_finding();
DROP FUNCTION csx_fan_out_audit();
DROP FUNCTION csx_hook_receive(uuid, text, text, text, bytea);
DROP FUNCTION csx_hook_merged(uuid, text);
DROP FUNCTION csx_hook_push(uuid);
DROP FUNCTION csx_fan_out(uuid, text, text, text, text, jsonb, jsonb, text[]);
DROP FUNCTION csx_severity_rank(text);
DROP TABLE external_findings;
DROP TABLE github_deliveries;
DROP TABLE github_inbox;
DROP TABLE connection_tickets;
DROP TABLE connection_deliveries;
DROP TABLE connections;
"""


def upgrade() -> None:
    op.get_bind().exec_driver_sql(UP_SQL)


def downgrade() -> None:
    op.get_bind().exec_driver_sql(DOWN_SQL)
