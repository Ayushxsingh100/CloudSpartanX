"""Phase 21: AI tasks, chat talks, switches, and the database role of the AI worker.

Plain SQL migration. It runs up, down and up again.
"""

from __future__ import annotations

from alembic import op

revision = "0007_ai_tasks_and_chat"
down_revision = "0006_finding_repair_states"
branch_labels = None
depends_on = None

UP_SQL = """
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'csx_ai') THEN
    CREATE ROLE csx_ai NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
END
$$;

-- A row means: off. The task '*' is every task of the project.
CREATE TABLE ai_switches (
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  task text NOT NULL CHECK (char_length(task) BETWEEN 1 AND 40),
  changed_by uuid NULL REFERENCES users(id) ON DELETE SET NULL,
  changed_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (project_id, task)
);

CREATE TABLE chat_talks (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL DEFAULT now() + interval '30 days'
);
CREATE INDEX chat_talks_owner_idx ON chat_talks (project_id, user_id, created_at DESC);

-- One request for a task. The state 'facts' means that no model was asked.
CREATE TABLE ai_runs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  talk_id uuid NULL REFERENCES chat_talks(id) ON DELETE SET NULL,
  task text NOT NULL CHECK (char_length(task) BETWEEN 1 AND 40),
  task_version text NOT NULL CHECK (char_length(task_version) BETWEEN 1 AND 16),
  facts jsonb NOT NULL,
  question text NOT NULL DEFAULT '' CHECK (char_length(question) <= 500),
  state text NOT NULL CHECK (state IN ('facts', 'waiting', 'running', 'done')),
  reason text NOT NULL DEFAULT '' CHECK (char_length(reason) <= 300),
  model_text text NULL CHECK (char_length(model_text) <= 2000),
  model_name text NOT NULL DEFAULT '' CHECK (char_length(model_name) <= 120),
  tokens_in integer NOT NULL DEFAULT 0,
  tokens_out integer NOT NULL DEFAULT 0,
  reserved_tokens integer NOT NULL DEFAULT 0 CHECK (reserved_tokens >= 0),
  cost_usd numeric NULL,
  reserved_cost_usd numeric NULL,
  attempts integer NOT NULL DEFAULT 0,
  lease_expires_at timestamptz NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz NULL
);
CREATE INDEX ai_runs_waiting_idx ON ai_runs (created_at) WHERE state IN ('waiting', 'running');
CREATE INDEX ai_runs_use_idx ON ai_runs (project_id, created_at);

CREATE TABLE chat_messages (
  seq bigserial PRIMARY KEY,
  talk_id uuid NOT NULL REFERENCES chat_talks(id) ON DELETE CASCADE,
  project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  question text NOT NULL CHECK (char_length(question) <= 500),
  answer text NOT NULL,
  sources jsonb NOT NULL DEFAULT '[]'::jsonb,
  data jsonb NOT NULL DEFAULT '{}'::jsonb,
  run_id uuid NULL REFERENCES ai_runs(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX chat_messages_talk_idx ON chat_messages (talk_id, seq);

-- The limits count the requests of every person of the project, and show nothing else.
CREATE OR REPLACE FUNCTION csx_ai_used(p_project_id uuid, p_task text, p_since timestamptz)
RETURNS TABLE (requests bigint, tokens bigint, money numeric, money_unknown bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT count(*),
    coalesce(sum(CASE WHEN state = 'done' THEN tokens_in + tokens_out
                      ELSE reserved_tokens END), 0),
    coalesce(sum(CASE WHEN state = 'done' THEN cost_usd ELSE reserved_cost_usd END), 0),
    count(*) FILTER (WHERE (CASE WHEN state = 'done' THEN cost_usd
                                 ELSE reserved_cost_usd END) IS NULL)
  FROM ai_runs
  WHERE csx_is_member(p_project_id) AND project_id = p_project_id AND state <> 'facts'
    AND created_at >= p_since AND (p_task IS NULL OR task = p_task);
$$;

-- An owner switches AI off: waiting work ends at once, whoever asked for it.
CREATE OR REPLACE FUNCTION csx_ai_stop(p_project_id uuid, p_task text) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_count integer;
BEGIN
  IF NOT csx_has_role(p_project_id, '{owner}') THEN
    RAISE EXCEPTION 'only an owner stops AI work';
  END IF;
  -- A request that a model already works on keeps counting against the limits.
  UPDATE ai_runs SET state = 'done', reason = 'AI was switched off', finished_at = now(),
    tokens_in = CASE WHEN state = 'running' THEN reserved_tokens ELSE 0 END,
    cost_usd = CASE WHEN state = 'running' THEN reserved_cost_usd ELSE 0 END
  WHERE project_id = p_project_id AND state IN ('waiting', 'running')
    AND (p_task = '*' OR task = p_task);
  GET DIAGNOSTICS v_count = ROW_COUNT;
  RETURN v_count;
END;
$$;
-- A deleted or ended talk takes its texts with it. The numbers stay, so limits still count.
CREATE OR REPLACE FUNCTION csx_ai_forget_talk() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
  UPDATE ai_runs SET question = '', facts = '{}'::jsonb, model_text = NULL,
    tokens_in = CASE WHEN state = 'running' THEN reserved_tokens ELSE tokens_in END,
    cost_usd = CASE WHEN state = 'running' THEN reserved_cost_usd
                    WHEN state = 'waiting' THEN 0 ELSE cost_usd END,
    state = CASE WHEN state IN ('waiting', 'running') THEN 'done' ELSE state END
  WHERE talk_id = OLD.id;
  RETURN OLD;
END;
$$;
CREATE TRIGGER chat_talks_forget BEFORE DELETE ON chat_talks
  FOR EACH ROW EXECUTE FUNCTION csx_ai_forget_talk();
REVOKE EXECUTE ON FUNCTION csx_ai_used(uuid, text, timestamptz), csx_ai_stop(uuid, text)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION csx_ai_used(uuid, text, timestamptz), csx_ai_stop(uuid, text)
  TO csx_api;

ALTER TABLE ai_switches ENABLE ROW LEVEL SECURITY;
ALTER TABLE chat_talks ENABLE ROW LEVEL SECURITY;
ALTER TABLE ai_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE chat_messages ENABLE ROW LEVEL SECURITY;

CREATE POLICY ai_switches_api_select ON ai_switches FOR SELECT TO csx_api
  USING (csx_is_member(project_id));
CREATE POLICY ai_switches_api_insert ON ai_switches FOR INSERT TO csx_api
  WITH CHECK (csx_has_role(project_id, '{owner}') AND changed_by = csx_current_user_id());
CREATE POLICY ai_switches_api_delete ON ai_switches FOR DELETE TO csx_api
  USING (csx_has_role(project_id, '{owner}'));
CREATE POLICY ai_switches_ai_select ON ai_switches FOR SELECT TO csx_ai USING (true);

-- A talk and its texts belong to one person.
CREATE POLICY chat_talks_api_select ON chat_talks FOR SELECT TO csx_api
  USING (user_id = csx_current_user_id() AND csx_is_member(project_id));
CREATE POLICY chat_talks_api_insert ON chat_talks FOR INSERT TO csx_api
  WITH CHECK (user_id = csx_current_user_id() AND csx_is_member(project_id));
CREATE POLICY chat_talks_api_delete ON chat_talks FOR DELETE TO csx_api
  USING (user_id = csx_current_user_id() AND csx_is_member(project_id));
CREATE POLICY chat_talks_worker_delete ON chat_talks FOR DELETE TO csx_worker
  USING (expires_at <= now());
CREATE POLICY chat_talks_worker_select ON chat_talks FOR SELECT TO csx_worker
  USING (expires_at <= now());

CREATE POLICY chat_messages_api_select ON chat_messages FOR SELECT TO csx_api
  USING (user_id = csx_current_user_id() AND csx_is_member(project_id));
CREATE POLICY chat_messages_api_insert ON chat_messages FOR INSERT TO csx_api
  WITH CHECK (user_id = csx_current_user_id() AND csx_is_member(project_id)
    AND EXISTS (SELECT 1 FROM chat_talks t WHERE t.id = talk_id
                AND t.project_id = chat_messages.project_id
                AND t.user_id = csx_current_user_id()));

CREATE POLICY ai_runs_api_select ON ai_runs FOR SELECT TO csx_api
  USING (user_id = csx_current_user_id() AND csx_is_member(project_id));
CREATE POLICY ai_runs_api_insert ON ai_runs FOR INSERT TO csx_api
  WITH CHECK (user_id = csx_current_user_id() AND csx_is_member(project_id)
    AND state IN ('facts', 'waiting') AND model_text IS NULL);
CREATE POLICY ai_runs_ai_select ON ai_runs FOR SELECT TO csx_ai USING (true);
CREATE POLICY ai_runs_ai_update ON ai_runs FOR UPDATE TO csx_ai USING (true) WITH CHECK (true);
CREATE POLICY ai_runs_worker_select ON ai_runs FOR SELECT TO csx_worker
  USING (created_at < now() - interval '30 days');
CREATE POLICY ai_runs_worker_delete ON ai_runs FOR DELETE TO csx_worker
  USING (created_at < now() - interval '30 days');

GRANT SELECT, INSERT, DELETE ON ai_switches TO csx_api;
GRANT SELECT, INSERT, DELETE ON chat_talks TO csx_api;
GRANT SELECT, INSERT ON chat_messages, ai_runs TO csx_api;
GRANT USAGE ON SEQUENCE chat_messages_seq_seq TO csx_api;

GRANT USAGE ON SCHEMA public TO csx_ai;
GRANT SELECT ON ai_runs, ai_switches TO csx_ai;
GRANT UPDATE (state, reason, model_text, model_name, tokens_in, tokens_out, cost_usd, attempts,
  lease_expires_at, finished_at) ON ai_runs TO csx_ai;

GRANT SELECT (expires_at), DELETE ON chat_talks TO csx_worker;
GRANT SELECT (created_at), DELETE ON ai_runs TO csx_worker;
"""

DOWN_SQL = """
DROP TABLE chat_messages;
DROP TABLE ai_runs;
DROP TABLE chat_talks;
DROP TABLE ai_switches;
DROP FUNCTION csx_ai_used(uuid, text, timestamptz);
DROP FUNCTION csx_ai_stop(uuid, text);
DROP FUNCTION csx_ai_forget_talk();
REVOKE USAGE ON SCHEMA public FROM csx_ai;
"""


def upgrade() -> None:
    op.get_bind().exec_driver_sql(UP_SQL)


def downgrade() -> None:
    op.get_bind().exec_driver_sql(DOWN_SQL)
