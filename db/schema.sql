-- AntiFox PostgreSQL schema (single source of truth)
-- Idempotent: safe to re-run (IF NOT EXISTS / OR REPLACE / DROP TRIGGER IF EXISTS).

-- =====================================================================
-- 0. generic: updated_at triggers
-- =====================================================================
CREATE OR REPLACE FUNCTION set_updated_at() RETURNS trigger AS $$
BEGIN NEW.updated_at = now(); RETURN NEW; END;
$$ LANGUAGE plpgsql;

-- =====================================================================
-- A. asset layer: companies / assets / company_scope
-- =====================================================================

CREATE TABLE IF NOT EXISTS companies (
    id         BIGSERIAL PRIMARY KEY,
    name       TEXT NOT NULL,
    nkey       TEXT NOT NULL UNIQUE,
    logo       TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_companies_nkey ON companies(nkey);
DROP TRIGGER IF EXISTS trg_companies_upd ON companies;
CREATE TRIGGER trg_companies_upd BEFORE UPDATE ON companies
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- antifox_is_inet tests whether text is a valid inet — exception-catching rather than PG16+'s pg_input_is_valid (cross-version).
-- Asset attribution uses it to filter dirty values before casting assets.ip ::inet (the ip column can contain non-IP text like domains).
CREATE OR REPLACE FUNCTION antifox_is_inet(txt text) RETURNS boolean AS $$
BEGIN
    IF txt IS NULL THEN RETURN false; END IF;
    PERFORM txt::inet;
    RETURN true;
EXCEPTION WHEN others THEN
    RETURN false;
END;
$$ LANGUAGE plpgsql IMMUTABLE;

CREATE TABLE IF NOT EXISTS assets (
    id              BIGSERIAL PRIMARY KEY,
    type            TEXT NOT NULL CHECK (type IN (
                        'root_domain','ip','subdomain','app','service','endpoint'
                    )),
    company_id      BIGINT REFERENCES companies(id) ON DELETE SET NULL,
    task_ids        BIGINT[] NOT NULL DEFAULT '{}',
    domain          TEXT,
    root_domain     TEXT,
    ip              TEXT,
    c_segment       CIDR,
    port            INTEGER CHECK (port BETWEEN 1 AND 65535),
    icp             TEXT,
    bound_domains   TEXT[]  NOT NULL DEFAULT '{}',
    open_ports      JSONB[] NOT NULL DEFAULT '{}',
    record_type     TEXT,
    record_value    TEXT[],
    bundle_id       TEXT,
    app_name        TEXT,
    category        TEXT,
    app_description TEXT,
    app_icp         TEXT,
    url             TEXT,
    service_type    TEXT CHECK (service_type IN ('http','other')),
    service_name    TEXT,
    favicon_mmh3    TEXT,
    status_code     INTEGER,
    content_length  BIGINT,
    page_title      TEXT,
    technologies    TEXT[]  NOT NULL DEFAULT '{}',
    auth            JSONB[] NOT NULL DEFAULT '{}',
    method          TEXT,
    params          JSONB[] NOT NULL DEFAULT '{}',
    extra           JSONB   NOT NULL DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_root_domain  ON assets(domain) WHERE type = 'root_domain';
CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_ip           ON assets(ip)     WHERE type = 'ip';
CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_subdomain    ON assets(domain, COALESCE(record_type,'')) WHERE type = 'subdomain';
CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_app_bundle   ON assets(bundle_id) WHERE type = 'app' AND bundle_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_app_name     ON assets(app_name)  WHERE type = 'app' AND bundle_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_service_http ON assets(url) WHERE type = 'service' AND service_type = 'http';
CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_service_other
    ON assets(COALESCE(domain,''), COALESCE(ip,''), port, service_name) WHERE type = 'service' AND service_type = 'other';
CREATE UNIQUE INDEX IF NOT EXISTS uq_av2_endpoint     ON assets(url, method) WHERE type = 'endpoint';
CREATE INDEX IF NOT EXISTS idx_av2_company      ON assets(company_id)       WHERE company_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_av2_company_type ON assets(company_id, type) WHERE company_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_av2_task_ids     ON assets USING GIN(task_ids);
CREATE INDEX IF NOT EXISTS idx_av2_domain       ON assets(domain)      WHERE domain IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_av2_root_domain  ON assets(root_domain) WHERE root_domain IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_av2_ip           ON assets(ip)          WHERE ip IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_av2_c_segment    ON assets USING GIST(c_segment inet_ops) WHERE c_segment IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_av2_technologies ON assets USING GIN(technologies) WHERE type = 'service';
CREATE INDEX IF NOT EXISTS idx_av2_bound_domains ON assets USING GIN(bound_domains) WHERE type = 'ip';
CREATE INDEX IF NOT EXISTS idx_av2_open_ports   ON assets USING GIN(open_ports)    WHERE type = 'ip';
CREATE INDEX IF NOT EXISTS idx_av2_last_seen    ON assets(last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_av2_type_seen    ON assets(type, last_seen DESC);
DROP TRIGGER IF EXISTS trg_av2_upd ON assets;
CREATE TRIGGER trg_av2_upd BEFORE UPDATE ON assets
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS company_scope (
    id         BIGSERIAL PRIMARY KEY,
    company_id BIGINT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL CHECK (kind IN ('domain','ip','cidr')),
    domain     TEXT,
    net        CIDR,
    raw        TEXT NOT NULL,
    reason     TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_sv2_domain UNIQUE (company_id, domain),
    CONSTRAINT uq_sv2_net    UNIQUE (company_id, net)
);
CREATE INDEX IF NOT EXISTS idx_sv2_domain  ON company_scope(domain)   WHERE kind = 'domain';
CREATE INDEX IF NOT EXISTS idx_sv2_net     ON company_scope USING GIST(net inet_ops) WHERE kind IN ('ip','cidr');
CREATE INDEX IF NOT EXISTS idx_sv2_company ON company_scope(company_id);

-- =====================================================================
-- B. reasoning/exploration layer
-- =====================================================================
CREATE TABLE IF NOT EXISTS explorations (
    id          BIGSERIAL PRIMARY KEY,
    description TEXT,
    goal        TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'open'
                  CHECK (status IN ('open','achieved','failed')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Per-task planner rounds drive cold-node debouncing and survive restarts.
ALTER TABLE explorations ADD COLUMN IF NOT EXISTS round_no BIGINT NOT NULL DEFAULT 0;
DROP TRIGGER IF EXISTS trg_exp_upd ON explorations;
CREATE TRIGGER trg_exp_upd BEFORE UPDATE ON explorations
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS exploration_nodes (
    id             BIGSERIAL PRIMARY KEY,
    exploration_id BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    kind           TEXT NOT NULL,
    payload        JSONB NOT NULL DEFAULT '{}',
    priority       INT  NOT NULL DEFAULT 0,
    state          TEXT NOT NULL DEFAULT 'open',
    origin         TEXT,
    owner          TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at   TIMESTAMPTZ,
    delete_reason  TEXT NOT NULL DEFAULT '',
    CONSTRAINT ck_node_kind CHECK (kind IN ('begin','goal','intent','fact','finding','hint','digest')),
    CONSTRAINT ck_node_state CHECK (
        (kind='begin'   AND state IN ('open')) OR
        (kind='intent'  AND state IN ('open','running','paused','deleting','done','blocked','exhausted','stopped','deleted')) OR
        (kind='goal'    AND state IN ('open','met','abandoned','not_achieved')) OR
        (kind='fact'    AND state IN ('confirmed','dismissed','origin')) OR
        (kind='finding' AND state IN ('confirmed','dismissed')) OR
        (kind='hint'    AND state IN ('active','consumed')) OR
        (kind='digest'  AND state IN ('active','superseded'))
    )
);
-- Content versions invalidate cached digest bodies. Cold stamps mark the first
-- planner round in which a node became structurally cold.
ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS content_version INT NOT NULL DEFAULT 0;
ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS cold_since_round BIGINT;
ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS delete_reason TEXT NOT NULL DEFAULT '';
-- Durable execution bookkeeping for worker claims (mirrors the active intent_runs row).
ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS started_at TIMESTAMPTZ;
ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS last_activity_at TIMESTAMPTZ;
ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS attempt_count INT NOT NULL DEFAULT 0;
-- Existing installations predate digest nodes, so widen their checks in place.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid='exploration_nodes'::regclass
          AND conname='ck_node_kind'
          AND pg_get_constraintdef(oid) NOT LIKE '%digest%'
    ) THEN
        ALTER TABLE exploration_nodes DROP CONSTRAINT ck_node_kind;
        ALTER TABLE exploration_nodes ADD CONSTRAINT ck_node_kind
            CHECK (kind IN ('begin','goal','intent','fact','finding','hint','digest'));
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid='exploration_nodes'::regclass
          AND conname='ck_node_state'
          AND (pg_get_constraintdef(oid) NOT LIKE '%superseded%'
            OR pg_get_constraintdef(oid) NOT LIKE '%paused%'
            OR pg_get_constraintdef(oid) NOT LIKE '%deleted%'
            OR pg_get_constraintdef(oid) NOT LIKE '%deleting%'
            OR pg_get_constraintdef(oid) NOT LIKE '%not_achieved%')
    ) THEN
        ALTER TABLE exploration_nodes DROP CONSTRAINT ck_node_state;
        ALTER TABLE exploration_nodes ADD CONSTRAINT ck_node_state CHECK (
            (kind='begin'   AND state IN ('open')) OR
            (kind='intent'  AND state IN ('open','running','paused','deleting','done','blocked','exhausted','stopped','deleted')) OR
            (kind='goal'    AND state IN ('open','met','abandoned','not_achieved')) OR
            (kind='fact'    AND state IN ('confirmed','dismissed','origin')) OR
            (kind='finding' AND state IN ('confirmed','dismissed')) OR
            (kind='hint'    AND state IN ('active','consumed')) OR
            (kind='digest'  AND state IN ('active','superseded'))
        );
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS idx_expnodes_part     ON exploration_nodes(exploration_id, kind);
CREATE INDEX IF NOT EXISTS idx_expnodes_frontier ON exploration_nodes(exploration_id, priority DESC)
    WHERE kind='intent' AND state='open';
DROP TRIGGER IF EXISTS trg_expnodes_upd ON exploration_nodes;
CREATE TRIGGER trg_expnodes_upd BEFORE UPDATE ON exploration_nodes
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Durable execution journal for claimed intents. Exactly one run per intent may
-- be running at a time; settled rows are kept as history for auditing/retries.
-- intent_id intentionally has no FK so the journal survives node-only retention
-- rules and does not block engagement TRUNCATE; exploration deletion cascades it.
CREATE TABLE IF NOT EXISTS intent_runs (
    id                BIGSERIAL PRIMARY KEY,
    exploration_id    BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    intent_id         BIGINT NOT NULL,
    owner             TEXT NOT NULL DEFAULT '',
    instance_id       TEXT NOT NULL DEFAULT '',
    attempt           INT NOT NULL DEFAULT 0,
    generation        BIGINT NOT NULL DEFAULT 0,
    state             TEXT NOT NULL DEFAULT 'running'
                          CHECK (state IN ('running','finished','interrupted','abandoned')),
    end_code          TEXT NOT NULL DEFAULT '',
    started_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_activity_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    lease_expires_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    ended_at          TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_intent_runs_active
    ON intent_runs(intent_id) WHERE state='running';
CREATE INDEX IF NOT EXISTS idx_intent_runs_intent ON intent_runs(intent_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_intent_runs_exploration ON intent_runs(exploration_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_intent_runs_instance_running
    ON intent_runs(instance_id) WHERE state='running';
CREATE INDEX IF NOT EXISTS idx_intent_runs_lease_running
    ON intent_runs(lease_expires_at) WHERE state='running';

CREATE TABLE IF NOT EXISTS exploration_edges (
    exploration_id BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    src_id         BIGINT NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    dst_id         BIGINT NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    rel            TEXT NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (exploration_id, src_id, rel, dst_id),
    CONSTRAINT ck_edge_noself CHECK (src_id <> dst_id),
    CONSTRAINT ck_edge_rel CHECK (rel IN ('spawns','derived_from','yields','proves','covers'))
);
CREATE INDEX IF NOT EXISTS idx_expedges_src ON exploration_edges(src_id, rel);
CREATE INDEX IF NOT EXISTS idx_expedges_dst ON exploration_edges(dst_id, rel);
CREATE INDEX IF NOT EXISTS idx_expedges_covers ON exploration_edges(exploration_id, dst_id, src_id) WHERE rel='covers';
-- Older installations used an inline relation CHECK. Recreate only that CHECK,
-- leaving the no-self-edge constraint untouched.
DO $$
DECLARE cname text;
BEGIN
    SELECT conname INTO cname FROM pg_constraint
    WHERE conrelid='exploration_edges'::regclass AND contype='c'
      AND pg_get_constraintdef(oid) LIKE '%rel%'
      AND pg_get_constraintdef(oid) NOT LIKE '%covers%';
    IF cname IS NOT NULL THEN
        EXECUTE 'ALTER TABLE exploration_edges DROP CONSTRAINT '||quote_ident(cname);
        ALTER TABLE exploration_edges ADD CONSTRAINT ck_edge_rel
            CHECK (rel IN ('spawns','derived_from','yields','proves','covers'));
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS exploration_anchors (
    node_id   BIGINT NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    asset_id  BIGINT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    PRIMARY KEY (node_id, asset_id)
);
CREATE INDEX IF NOT EXISTS idx_anchor_asset ON exploration_anchors(asset_id);

CREATE TABLE IF NOT EXISTS activity (
    id                 BIGSERIAL PRIMARY KEY,
    exploration_id     BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    node_id            BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    worker             TEXT,
    kind               TEXT,
    tool               TEXT,
    tool_use_id        TEXT,
    is_error           BOOLEAN NOT NULL DEFAULT false,
    summary            TEXT,
    detail             TEXT,
    input_tokens       INTEGER,
    output_tokens      INTEGER,
    cache_read_tokens  INTEGER,
    cache_write_tokens INTEGER,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_act_node  ON activity(exploration_id, node_id, id);
CREATE INDEX IF NOT EXISTS idx_act_since ON activity(exploration_id, id);

-- =====================================================================
-- C. LLM profiles
-- =====================================================================
CREATE TABLE IF NOT EXISTS settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS llm_profiles (
    id               BIGSERIAL PRIMARY KEY,
    name             TEXT NOT NULL UNIQUE,
    format           TEXT NOT NULL CHECK (format IN ('openai','anthropic')),
    base_url         TEXT,
    proxy            TEXT,
    model            TEXT NOT NULL,
    api_key          TEXT,
    api_key_hint     TEXT,
    rate_per_second  DOUBLE PRECISION NOT NULL DEFAULT 0,
    rate_per_minute  DOUBLE PRECISION NOT NULL DEFAULT 0,
    context_window_k INTEGER NOT NULL DEFAULT 0,
    reasoning_effort TEXT NOT NULL DEFAULT '',
    is_default       BOOLEAN NOT NULL DEFAULT false,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_llm_one_default ON llm_profiles(is_default) WHERE is_default;
DROP TRIGGER IF EXISTS trg_llm_upd ON llm_profiles;
CREATE TRIGGER trg_llm_upd BEFORE UPDATE ON llm_profiles
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
-- LLM rotation (failover): priority = chain-order weight (DESC; the active profile always ranks first); pool_exclude = not a fallback target.
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS priority     INTEGER NOT NULL DEFAULT 0;
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS pool_exclude BOOLEAN NOT NULL DEFAULT false;
-- custom session header: when set, every LLM request carries this HTTP header (value = current conversation session id) for gateways
-- doing per-session prompt caching / sticky routing (e.g. opencode zen). Empty = not sent.
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS session_header_key TEXT NOT NULL DEFAULT '';
-- circuit-breaker state: the in-process state is authoritative; persisted only to restore unexpired cooldown windows after restart.
CREATE TABLE IF NOT EXISTS llm_profile_health (
    profile_id BIGINT PRIMARY KEY REFERENCES llm_profiles(id) ON DELETE CASCADE,
    fails      INTEGER NOT NULL DEFAULT 0,
    trips      INTEGER NOT NULL DEFAULT 0,
    open_until TIMESTAMPTZ,
    last_error TEXT NOT NULL DEFAULT '',
    last_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Always-on per-provider-call metering. Unlike llm_records, this ledger never
-- stores prompts or responses and is not subject to debug-trace retention.
CREATE TABLE IF NOT EXISTS llm_usage (
    id             BIGSERIAL PRIMARY KEY,
    ts             TIMESTAMPTZ NOT NULL DEFAULT now(),
    task_id        TEXT,
    exploration_id BIGINT,
    worker         TEXT,
    model          TEXT,
    profile_name   TEXT,
    latency_ms     BIGINT NOT NULL DEFAULT 0,
    attempts       INTEGER NOT NULL DEFAULT 0,
    input_tokens   INTEGER NOT NULL DEFAULT 0,
    output_tokens  INTEGER NOT NULL DEFAULT 0,
    cache_read     INTEGER NOT NULL DEFAULT 0,
    cache_write    INTEGER NOT NULL DEFAULT 0,
    status         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_llm_usage_task ON llm_usage(task_id, id);
CREATE INDEX IF NOT EXISTS idx_llm_usage_profile ON llm_usage(profile_name, id);
CREATE INDEX IF NOT EXISTS idx_llm_usage_exp ON llm_usage(exploration_id, id);

-- Opt-in raw wire traces. llmrec caps bodies and InsertLLMRecord enforces the
-- configured row retention limit, including error and retry attempts.
CREATE TABLE IF NOT EXISTS llm_records (
    id             BIGSERIAL PRIMARY KEY,
    ts             TIMESTAMPTZ NOT NULL DEFAULT now(),
    session_id     TEXT,
    task_id        TEXT,
    exploration_id BIGINT,
    worker         TEXT,
    model          TEXT,
    profile_name   TEXT,
    latency_ms     BIGINT NOT NULL DEFAULT 0,
    attempt_count  INTEGER NOT NULL DEFAULT 0,
    http_attempts  TEXT NOT NULL DEFAULT '[]',
    input_tokens   INTEGER NOT NULL DEFAULT 0,
    output_tokens  INTEGER NOT NULL DEFAULT 0,
    cache_read     INTEGER NOT NULL DEFAULT 0,
    cache_write    INTEGER NOT NULL DEFAULT 0,
    status         TEXT NOT NULL,
    error          TEXT,
    request_body   TEXT NOT NULL DEFAULT '',
    response_body  TEXT NOT NULL DEFAULT '',
    raw_request    TEXT NOT NULL DEFAULT '',
    raw_response   TEXT NOT NULL DEFAULT '',
    truncated      BOOLEAN NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS idx_llm_records_task ON llm_records(task_id, id);
CREATE INDEX IF NOT EXISTS idx_llm_records_profile ON llm_records(profile_name, id);

-- =====================================================================
-- D. task layer
-- =====================================================================
CREATE TABLE IF NOT EXISTS tasks (
    id             BIGSERIAL PRIMARY KEY,
    name           TEXT NOT NULL DEFAULT '',   -- short task name/goal (e.g. website pentest / internal test); empty = falls back to #id·description
    description    TEXT NOT NULL,
    goal           TEXT NOT NULL,
    exploration_id BIGINT NOT NULL UNIQUE
                     REFERENCES explorations(id) ON DELETE RESTRICT,
    status         TEXT NOT NULL DEFAULT 'created'
                     CHECK (status IN ('created','running','paused','interrupted','awaiting_acknowledgement','done','failed','timeout')),
    paused         BOOLEAN NOT NULL DEFAULT false,
    llm_profile_id BIGINT REFERENCES llm_profiles(id) ON DELETE SET NULL,
    company_id     BIGINT REFERENCES companies(id) ON DELETE SET NULL,
    parent_ref     TEXT,
    timeout_seconds INTEGER NOT NULL DEFAULT 0,
    first_run_at   TIMESTAMPTZ,
    deadline_at    TIMESTAMPTZ,
    deleted_at     TIMESTAMPTZ,
    completed_at   TIMESTAMPTZ,
    started_at     TIMESTAMPTZ,
    heartbeat_at   TIMESTAMPTZ,
    run_token      TEXT NOT NULL DEFAULT '',
    lifecycle_reason TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS name TEXT NOT NULL DEFAULT '';  -- adds the column to existing databases
-- task egress proxy choice: '' = follow global (use the global proxy if configured) | 'direct' = force direct | 'proxy' = use global proxy.
-- the MITM upstream is set from this when the task runs/activates (hides the source IP).
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS egress TEXT NOT NULL DEFAULT '';
-- Optional planner heartbeat. Zero disables timer-driven planning; edge-triggered
-- planning remains active. Positive values are normalized by the DB setter.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS plan_heartbeat_seconds INTEGER NOT NULL DEFAULT 0;
-- When true, the final goal proof/goal_met requires full scope/domain coverage.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS coverage_required BOOLEAN NOT NULL DEFAULT false;
-- Truthful task lifecycle bookkeeping. run_token fences late writers from old runs.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS started_at TIMESTAMPTZ;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS heartbeat_at TIMESTAMPTZ;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS run_token TEXT NOT NULL DEFAULT '';
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS lifecycle_reason TEXT NOT NULL DEFAULT '';
-- Existing installations have an inline CHECK that predates interrupted/
-- awaiting_acknowledgement; widen only that constraint in place.
DO $$
DECLARE cname text;
BEGIN
    SELECT conname INTO cname
    FROM pg_constraint
    WHERE conrelid='tasks'::regclass AND contype='c'
      AND pg_get_constraintdef(oid) LIKE '%status%'
      AND (pg_get_constraintdef(oid) NOT LIKE '%interrupted%'
        OR pg_get_constraintdef(oid) NOT LIKE '%awaiting_acknowledgement%');
    IF cname IS NOT NULL THEN
        EXECUTE 'ALTER TABLE tasks DROP CONSTRAINT ' || quote_ident(cname);
        ALTER TABLE tasks ADD CONSTRAINT ck_tasks_status
            CHECK (status IN ('created','running','paused','interrupted','awaiting_acknowledgement','done','failed','timeout'));
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS idx_tasks_alive  ON tasks(created_at DESC) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status)          WHERE deleted_at IS NULL;
-- Evidence-gated completion contract. Legacy/pentest tasks keep unlimited
-- planner rounds; proof tasks use explicit round budgets and deliverable manifests.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS task_mode TEXT NOT NULL DEFAULT 'pentest';
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS max_planner_rounds INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS planner_rounds_used INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS completion_id TEXT;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS completion_result TEXT;
DROP TRIGGER IF EXISTS trg_tasks_upd ON tasks;
CREATE TRIGGER trg_tasks_upd BEFORE UPDATE ON tasks
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Durable per-task scope. Explicitly inserted assets create conservative auto
-- rows; add_task_scope creates agent rows. These rows are the coverage denominator.
CREATE TABLE IF NOT EXISTS task_scope (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL CHECK (kind IN ('company','root_domain','subdomain','ip','cidr','icp','keyword')),
    company_id  BIGINT REFERENCES companies(id) ON DELETE CASCADE,
    domain      TEXT,
    net         CIDR,
    value       TEXT,
    source      TEXT NOT NULL DEFAULT 'auto' CHECK (source IN ('auto','agent','manual')),
    reason      TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_task_scope ON task_scope(
    task_id, kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(company_id,0), COALESCE(value,''));
CREATE INDEX IF NOT EXISTS idx_task_scope_domain ON task_scope(domain) WHERE kind IN ('root_domain','subdomain');
CREATE INDEX IF NOT EXISTS idx_task_scope_net ON task_scope USING GIST(net inet_ops) WHERE kind IN ('ip','cidr');
CREATE INDEX IF NOT EXISTS idx_task_scope_company ON task_scope(company_id) WHERE kind = 'company';
-- false: the task's assets.task_ids linkage still has to be copied into
-- task_scope. Tasks that exist when the column is added get false; tasks
-- created afterwards record their scope as it is authorized and start true.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS scope_carried BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE tasks ALTER COLUMN scope_carried SET DEFAULT true;

-- =====================================================================
-- E. agents / prompt templates / variable catalog
-- =====================================================================
CREATE TABLE IF NOT EXISTS agents (
    id                BIGSERIAL PRIMARY KEY,
    key               TEXT NOT NULL UNIQUE CHECK (key ~ '^[a-z][a-z0-9_]*$'),
    name              TEXT NOT NULL,
    description       TEXT,
    role              TEXT NOT NULL,
    builtin           BOOLEAN NOT NULL DEFAULT true,
    enabled           BOOLEAN NOT NULL DEFAULT true,
    llm_profile_id    BIGINT REFERENCES llm_profiles(id) ON DELETE SET NULL,
    current_prompt_id BIGINT,
    max_turns         INTEGER NOT NULL DEFAULT 0,
    run_seconds       INTEGER NOT NULL DEFAULT 600,
    web_search        BOOLEAN NOT NULL DEFAULT false,
    interactive_shell BOOLEAN NOT NULL DEFAULT false,
    wrapup_prompt     TEXT NOT NULL DEFAULT '',
    wrapup_max_turns  INTEGER NOT NULL DEFAULT 0,
    task_timeout_wrapup_prompt    TEXT NOT NULL DEFAULT '',
    task_timeout_wrapup_max_turns INTEGER NOT NULL DEFAULT 0,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT agents_role_ck CHECK (role IN ('goals','main','planner','worker','assistant'))
);
DROP TRIGGER IF EXISTS trg_agents_upd ON agents;
CREATE TRIGGER trg_agents_upd BEFORE UPDATE ON agents
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS agent_prompts (
    id            BIGSERIAL PRIMARY KEY,
    agent_id      BIGINT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    version       INT NOT NULL,
    template_text TEXT NOT NULL,
    note          TEXT,
    updated_by    TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (agent_id, version)
);
-- circular FK: agents.current_prompt_id → agent_prompts.id (added after both tables exist)
DO $$ BEGIN
    ALTER TABLE agents ADD CONSTRAINT fk_agents_curprompt
        FOREIGN KEY (current_prompt_id) REFERENCES agent_prompts(id) ON DELETE SET NULL;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

CREATE TABLE IF NOT EXISTS agent_prompt_vars (
    id          BIGSERIAL PRIMARY KEY,
    agent_id    BIGINT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    var_name    TEXT NOT NULL,
    description TEXT,
    example     TEXT,
    source      TEXT NOT NULL CHECK (source IN ('exploration','runtime','distilled')),
    UNIQUE (agent_id, var_name)
);

-- =====================================================================
-- F. MCP servers
-- =====================================================================
CREATE TABLE IF NOT EXISTS mcp_servers (
    id              BIGSERIAL PRIMARY KEY,
    name            TEXT NOT NULL UNIQUE,
    transport       TEXT NOT NULL CHECK (transport IN ('stdio','http')),
    command         TEXT,
    args            JSONB NOT NULL DEFAULT '[]',
    env             JSONB NOT NULL DEFAULT '{}',
    headers         JSONB NOT NULL DEFAULT '{}',  -- http transport request headers (separate from env)
    url             TEXT,
    description     TEXT NOT NULL DEFAULT '',
    timeout_seconds INT NOT NULL DEFAULT 30,      -- connect + tools/list timeout (0 = platform default ~90s)
    enabled         BOOLEAN NOT NULL DEFAULT true,
    status          TEXT NOT NULL DEFAULT '',     -- '' | 'ok' | 'error' (last health-check result)
    status_at       TIMESTAMPTZ,                  -- when the last health check ran
    status_error    TEXT NOT NULL DEFAULT '',      -- last error message (empty when ok)
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
DROP TRIGGER IF EXISTS trg_mcp_upd ON mcp_servers;
CREATE TRIGGER trg_mcp_upd BEFORE UPDATE ON mcp_servers
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- default data-source placeholder: ScopeSentry asset-sync MCP (address and auth left empty, disabled).
-- lets the "asset sync" page detect whether a data source is configured; the user fills in url and X-API-Key on the page, then enables it.
-- inserted only if absent — never overwrites a user-configured/enabled server (schema.sql runs on every startup).
INSERT INTO mcp_servers (name, transport, url, env, enabled)
VALUES ('ScopeSentry', 'http', NULL, '{"X-API-Key":""}', false)
ON CONFLICT (name) DO NOTHING;

CREATE TABLE IF NOT EXISTS mcp_tools_cache (
    id            BIGSERIAL PRIMARY KEY,
    server_id     BIGINT NOT NULL REFERENCES mcp_servers(id) ON DELETE CASCADE,
    tool_name     TEXT NOT NULL,
    description   TEXT,
    schema        JSONB,
    discovered_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (server_id, tool_name)
);

-- MCP tool-call stats (observability, analogous to skill_stats). +1 each time an agent executes an MCP tool,
-- aggregated by (server_name, tool_name, agent_key). Feeds the MCP admin page monitoring panel.
CREATE TABLE IF NOT EXISTS mcp_stats (
    server_name TEXT NOT NULL,
    tool_name   TEXT NOT NULL,
    agent_key   TEXT NOT NULL DEFAULT '',
    calls       BIGINT NOT NULL DEFAULT 0,
    last_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (server_name, tool_name, agent_key)
);
CREATE INDEX IF NOT EXISTS idx_mcp_stats_server ON mcp_stats(server_name);

-- Migration: add new columns to existing mcp_servers tables.
ALTER TABLE mcp_servers ADD COLUMN IF NOT EXISTS headers JSONB NOT NULL DEFAULT '{}';
ALTER TABLE mcp_servers ADD COLUMN IF NOT EXISTS description TEXT NOT NULL DEFAULT '';
ALTER TABLE mcp_servers ADD COLUMN IF NOT EXISTS timeout_seconds INT NOT NULL DEFAULT 30;
ALTER TABLE mcp_servers ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT '';
ALTER TABLE mcp_servers ADD COLUMN IF NOT EXISTS status_at TIMESTAMPTZ;
ALTER TABLE mcp_servers ADD COLUMN IF NOT EXISTS status_error TEXT NOT NULL DEFAULT '';

-- =====================================================================
-- G. visibility: agent × mcp / skill
-- =====================================================================
CREATE TABLE IF NOT EXISTS agent_visibility (
    agent_id      BIGINT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    resource_kind TEXT   NOT NULL CHECK (resource_kind IN ('mcp')),
    resource_id   BIGINT NOT NULL,
    mcp_tool_name TEXT   NOT NULL DEFAULT '',
    enabled       BOOLEAN NOT NULL DEFAULT true,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, resource_kind, resource_id, mcp_tool_name)
);
CREATE INDEX IF NOT EXISTS idx_vis_resource ON agent_visibility(resource_kind, resource_id);

CREATE TABLE IF NOT EXISTS agent_skill_visibility (
    agent_id   BIGINT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    skill_name TEXT   NOT NULL,
    enabled    BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, skill_name)
);
CREATE INDEX IF NOT EXISTS idx_askv_skill ON agent_skill_visibility(skill_name);

-- Skill-usage stats (same observability idea): +1 each time a skill is loaded by an agent, aggregated by (skill, agent).
-- Feeds the "Skills" page monitoring panel — which skills actually get reused, how often, by whom, and when last.
CREATE TABLE IF NOT EXISTS skill_stats (
    skill_name TEXT NOT NULL,
    agent_key  TEXT NOT NULL DEFAULT '',
    calls      BIGINT NOT NULL DEFAULT 0,
    last_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (skill_name, agent_key)
);
CREATE INDEX IF NOT EXISTS idx_skill_stats_name ON skill_stats(skill_name);

-- =====================================================================
-- H. built-in tool catalog
-- =====================================================================
CREATE TABLE IF NOT EXISTS tools (
    key         TEXT PRIMARY KEY,
    system      BOOLEAN NOT NULL DEFAULT true,
    description TEXT    NOT NULL DEFAULT '',
    schema      JSONB   NOT NULL DEFAULT '{}',
    agents      JSONB   NOT NULL DEFAULT '[]',
    enabled     BOOLEAN NOT NULL DEFAULT true,
    kind        TEXT    NOT NULL DEFAULT 'builtin',
    exec        JSONB   NOT NULL DEFAULT '{}',
    deferred    BOOLEAN NOT NULL DEFAULT false,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE tools ADD COLUMN IF NOT EXISTS user_modified BOOLEAN NOT NULL DEFAULT false;
DROP TRIGGER IF EXISTS trg_tools_upd ON tools;
CREATE TRIGGER trg_tools_upd BEFORE UPDATE ON tools
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =====================================================================
-- I. conversations (chat page)
-- =====================================================================
CREATE TABLE IF NOT EXISTS conversations (
    id             BIGSERIAL PRIMARY KEY,
    agent_key      TEXT NOT NULL,
    title          TEXT NOT NULL DEFAULT '',
    llm_profile_id BIGINT REFERENCES llm_profiles(id) ON DELETE SET NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
DROP TRIGGER IF EXISTS trg_conversations_upd ON conversations;
CREATE TRIGGER trg_conversations_upd BEFORE UPDATE ON conversations
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS conversation_activities (
    id                 BIGSERIAL PRIMARY KEY,
    conversation_id    BIGINT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    worker             TEXT,
    kind               TEXT,
    tool               TEXT,
    tool_use_id        TEXT,
    is_error           BOOLEAN NOT NULL DEFAULT false,
    summary            TEXT,
    detail             TEXT,
    input_tokens       INTEGER,
    output_tokens      INTEGER,
    cache_read_tokens  INTEGER,
    cache_write_tokens INTEGER,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_conv_act ON conversation_activities(conversation_id, id);

-- =====================================================================
-- J. agent triggers
-- =====================================================================
CREATE TABLE IF NOT EXISTS agent_triggers (
    id                          BIGSERIAL PRIMARY KEY,
    agent_key                   TEXT NOT NULL,
    enabled                     BOOLEAN NOT NULL DEFAULT true,
    interval_sec                INTEGER NOT NULL DEFAULT 0,
    on_finding                  BOOLEAN NOT NULL DEFAULT false,
    on_goal_met                 BOOLEAN NOT NULL DEFAULT false,
    on_task_timeout             BOOLEAN NOT NULL DEFAULT false,
    interval_message            TEXT NOT NULL DEFAULT '',
    finding_message             TEXT NOT NULL DEFAULT '',
    goal_message                TEXT NOT NULL DEFAULT '',
    task_timeout_message        TEXT NOT NULL DEFAULT '',
    last_fire                   TIMESTAMPTZ,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_agent_triggers_agent ON agent_triggers(agent_key);
DROP TRIGGER IF EXISTS trg_agent_triggers_upd ON agent_triggers;
CREATE TRIGGER trg_agent_triggers_upd BEFORE UPDATE ON agent_triggers
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS scheduler_state (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL DEFAULT ''
);

-- =====================================================================
-- K. intercept rules
-- =====================================================================
CREATE TABLE IF NOT EXISTS intercept_rules (
    id              BIGSERIAL PRIMARY KEY,
    name            TEXT NOT NULL,
    enabled         BOOLEAN NOT NULL DEFAULT true,
    priority        INTEGER NOT NULL DEFAULT 0,
    match_target    TEXT NOT NULL CHECK (match_target IN ('tool_name', 'tool_input')),
    match_type      TEXT NOT NULL CHECK (match_type IN ('string', 'regex')),
    pattern         TEXT NOT NULL,
    action          TEXT NOT NULL CHECK (action IN ('allow', 'deny', 'ask')),
    message         TEXT NOT NULL DEFAULT '',
    timeout_enabled BOOLEAN NOT NULL DEFAULT true,
    timeout_seconds INTEGER NOT NULL DEFAULT 60,
    timeout_action  TEXT    NOT NULL DEFAULT 'deny',
    -- NULL = no expiry. Expired rows remain editable but stop matching immediately.
    expires_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
ALTER TABLE intercept_rules ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;
DROP TRIGGER IF EXISTS trg_intercept_rules_upd ON intercept_rules;
CREATE TRIGGER trg_intercept_rules_upd BEFORE UPDATE ON intercept_rules
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS intercept_pending (
    id              BIGSERIAL PRIMARY KEY,
    rule_id         BIGINT REFERENCES intercept_rules(id) ON DELETE SET NULL,
    conversation_id BIGINT REFERENCES conversations(id) ON DELETE CASCADE,
    task_id         TEXT,
    agent_name      TEXT NOT NULL DEFAULT '',
    tool_name       TEXT NOT NULL,
    tool_input      JSONB NOT NULL DEFAULT '{}',
    status          TEXT NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending', 'allowed', 'denied', 'timeout')),
    decided_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
ALTER TABLE intercept_pending ADD COLUMN IF NOT EXISTS reason TEXT NOT NULL DEFAULT '';
ALTER TABLE intercept_pending ADD COLUMN IF NOT EXISTS decision_source TEXT NOT NULL DEFAULT 'rule';
ALTER TABLE intercept_pending ADD COLUMN IF NOT EXISTS audit JSONB;
CREATE INDEX IF NOT EXISTS idx_intercept_pending_status ON intercept_pending(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_intercept_pending_task   ON intercept_pending(task_id, created_at DESC);

-- =====================================================================
-- L. finding persistence
-- =====================================================================
CREATE TABLE IF NOT EXISTS findings (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    node_id     BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    vulnclass   TEXT NOT NULL DEFAULT '',
    severity    TEXT NOT NULL DEFAULT '',
    summary     TEXT NOT NULL DEFAULT '',
    evidence    TEXT NOT NULL DEFAULT '',
    worker      TEXT NOT NULL DEFAULT '',
    asset_ids   JSONB NOT NULL DEFAULT '[]',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_findings_task ON findings(task_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_findings_time ON findings(created_at DESC);
-- inline-recorded structured reproduction (entry_point/prerequisites/steps[{request,expected,proves}]/provenance):
-- filled in report_finding when the agent confirms a vuln; requests are verbatim from real execution → post-hoc enrichment only writes prose, no big regeneration.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS reproduction JSONB;
-- Evidence versions are independent of AI enrichment and task lifetime.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS evidence_version BIGINT NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS report_evidence_version BIGINT NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS enrichment_evidence_version BIGINT NOT NULL DEFAULT 0;

-- Immutable request/response copies made when traffic is bound to a finding.
-- BYTEA preserves the captured bytes; no traffic-store foreign key is intentional.
CREATE TABLE IF NOT EXISTS evidence_snapshots (
    id              BIGSERIAL PRIMARY KEY,
    finding_id      BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    exchange_id     TEXT NOT NULL,
    request         BYTEA NOT NULL,
    response        BYTEA NOT NULL,
    request_sha256  TEXT NOT NULL CHECK (request_sha256 ~ '^[0-9a-f]{64}$'),
    response_sha256 TEXT NOT NULL CHECK (response_sha256 ~ '^[0-9a-f]{64}$'),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    captured_at     TIMESTAMPTZ
);
ALTER TABLE evidence_snapshots ADD COLUMN IF NOT EXISTS captured_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS idx_evidence_snapshots_finding ON evidence_snapshots(finding_id, id);

-- Each insert is a new binding version. Notes and ordering are versioned with the
-- binding instead of mutating the snapshot or an earlier report's source material.
CREATE TABLE IF NOT EXISTS finding_evidence_bindings (
    finding_id  BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    node_id     BIGINT NOT NULL,
    version     BIGINT NOT NULL CHECK (version > 0),
    snapshot_id BIGINT NOT NULL REFERENCES evidence_snapshots(id) ON DELETE CASCADE,
    role        TEXT NOT NULL CHECK (role IN ('baseline','proof','verification','supporting')),
    notes       TEXT NOT NULL DEFAULT '',
    sort_order  INTEGER NOT NULL DEFAULT 0,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (finding_id, version),
    UNIQUE (snapshot_id)
);
CREATE INDEX IF NOT EXISTS idx_evidence_bindings_node ON finding_evidence_bindings(node_id, sort_order, version);

CREATE TABLE IF NOT EXISTS finding_retests (
    id              BIGSERIAL PRIMARY KEY,
    finding_id      BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    node_id         BIGINT NOT NULL,
    binding_version BIGINT NOT NULL,
    outcome         TEXT NOT NULL CHECK (outcome IN ('reproduced','fixed','inconclusive')),
    comparable      BOOLEAN NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (finding_id, binding_version),
    FOREIGN KEY (finding_id, binding_version)
        REFERENCES finding_evidence_bindings(finding_id, version) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_finding_retests_node ON finding_retests(node_id, created_at DESC);

-- Immutability is enforced below the API as well. Engagement resets use TRUNCATE,
-- which intentionally does not fire these row triggers.
CREATE OR REPLACE FUNCTION reject_evidence_mutation() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'immutable evidence % cannot be %', TG_TABLE_NAME, TG_OP;
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS trg_evidence_snapshots_immutable ON evidence_snapshots;
CREATE TRIGGER trg_evidence_snapshots_immutable BEFORE UPDATE OR DELETE ON evidence_snapshots
    FOR EACH ROW EXECUTE FUNCTION reject_evidence_mutation();
DROP TRIGGER IF EXISTS trg_evidence_bindings_immutable ON finding_evidence_bindings;
CREATE TRIGGER trg_evidence_bindings_immutable BEFORE UPDATE OR DELETE ON finding_evidence_bindings
    FOR EACH ROW EXECUTE FUNCTION reject_evidence_mutation();
DROP TRIGGER IF EXISTS trg_finding_retests_immutable ON finding_retests;
CREATE TRIGGER trg_finding_retests_immutable BEFORE UPDATE OR DELETE ON finding_retests
    FOR EACH ROW EXECUTE FUNCTION reject_evidence_mutation();

-- =====================================================================
-- M. backend log persistence
-- =====================================================================
CREATE TABLE IF NOT EXISTS server_logs (
    id         BIGSERIAL PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    level      TEXT NOT NULL DEFAULT 'info',
    tag        TEXT NOT NULL DEFAULT '',
    text       TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_server_logs_id ON server_logs(id DESC);

-- =====================================================================
-- N. multi-user RBAC (AntiFox platform permissions: users / roles / permissions / grants)
-- =====================================================================
CREATE TABLE IF NOT EXISTS rbac_users (
    id            TEXT PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    display_name  TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL,
    enabled       BOOLEAN NOT NULL DEFAULT true,
    is_builtin    BOOLEAN NOT NULL DEFAULT false,
    token_version INT NOT NULL DEFAULT 0,  -- incremented on password change/disable; JWTs with an old version are invalid (forced re-login)
    must_change_password BOOLEAN NOT NULL DEFAULT false,  -- weak default password at first boot: forced password change on first login
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE rbac_users ADD COLUMN IF NOT EXISTS token_version INT NOT NULL DEFAULT 0;  -- adds the column to existing databases (idempotent)
ALTER TABLE rbac_users ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT false;  -- adds the column to existing databases (idempotent)

CREATE TABLE IF NOT EXISTS rbac_roles (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    scope       TEXT NOT NULL DEFAULT 'assigned',   -- all | assigned | own
    is_system   BOOLEAN NOT NULL DEFAULT false,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS rbac_permissions (
    key         TEXT PRIMARY KEY,
    description TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS rbac_role_permissions (
    role_id        TEXT NOT NULL REFERENCES rbac_roles(id) ON DELETE CASCADE,
    permission_key TEXT NOT NULL,
    PRIMARY KEY (role_id, permission_key)
);

CREATE TABLE IF NOT EXISTS rbac_user_roles (
    user_id TEXT NOT NULL REFERENCES rbac_users(id) ON DELETE CASCADE,
    role_id TEXT NOT NULL REFERENCES rbac_roles(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, role_id)
);
CREATE INDEX IF NOT EXISTS idx_rbac_user_roles_user ON rbac_user_roles(user_id);
CREATE INDEX IF NOT EXISTS idx_rbac_role_perms_role ON rbac_role_permissions(role_id);

-- =====================================================================
-- O. audit log (platform-operation / login auditing; extensible into a full audit center later)
-- =====================================================================
CREATE TABLE IF NOT EXISTS audit_logs (
    id         BIGSERIAL PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor      TEXT NOT NULL DEFAULT '',   -- actor username
    category   TEXT NOT NULL DEFAULT '',   -- auth / rbac / task / ...
    action     TEXT NOT NULL DEFAULT '',   -- login / login_failed / create_user / ...
    result     TEXT NOT NULL DEFAULT 'success', -- success / fail
    ip         TEXT NOT NULL DEFAULT '',
    message    TEXT NOT NULL DEFAULT '',
    detail     JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_id ON audit_logs(id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_actor ON audit_logs(actor);
CREATE INDEX IF NOT EXISTS idx_audit_logs_cat ON audit_logs(category, action);

-- §P finding enrichment: AI-generated / manually-edited structured vuln data overlaid on the raw finding node (the node payload is untouched).
-- keyed canonically by exploration node id; shared by report and findings page. source: ai | manual.
CREATE TABLE IF NOT EXISTS finding_enrichment (
    node_id      BIGINT PRIMARY KEY,
    name         TEXT NOT NULL DEFAULT '',   -- polished vulnerability name
    target       TEXT NOT NULL DEFAULT '',   -- affected host / URL
    module       TEXT NOT NULL DEFAULT '',
    severity     TEXT NOT NULL DEFAULT '',   -- manually overridable (empty = inherit from node)
    status       TEXT NOT NULL DEFAULT 'open', -- open|confirmed|fixed|false_positive|ignored
    cvss_score   REAL NOT NULL DEFAULT 0,
    cvss_vector  TEXT NOT NULL DEFAULT '',
    cvss_metrics JSONB NOT NULL DEFAULT '{}'::jsonb,
    description  JSONB NOT NULL DEFAULT '[]'::jsonb, -- string[]
    test_process JSONB NOT NULL DEFAULT '[]'::jsonb, -- [{type,content}]
    risk_analysis JSONB NOT NULL DEFAULT '[]'::jsonb, -- string[]
    remediation  JSONB NOT NULL DEFAULT '[]'::jsonb, -- string[]
    source       TEXT NOT NULL DEFAULT 'ai',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_finding_enrichment_status ON finding_enrichment(status);

-- §P2 finding evidence screenshots: linked by exploration node id; files under dataDir/report_assets/evidence/<node_id>/.
-- shared by findings-page display and report (DOCX/MD) reproduction steps; step_index maps to the reproduction step (0 = overview).
CREATE TABLE IF NOT EXISTS finding_evidence (
    id          BIGSERIAL PRIMARY KEY,
    node_id     BIGINT NOT NULL,
    filename    TEXT NOT NULL,                -- filename under report_assets/evidence/<node_id>/
    caption     TEXT NOT NULL DEFAULT '',     -- caption
    step_index  INT NOT NULL DEFAULT 0,       -- linked reproduction-step index (0 = unspecified/overview)
    sort_order  INT NOT NULL DEFAULT 0,       -- display order
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_finding_evidence_node ON finding_evidence(node_id);

-- §P3 finding↔traffic links: associates recorded traffic (an exchange in the MITM index) with a finding as evidence.
-- packet metadata lives in the traffic store (SQLite); links live here (PG); source = manual (traffic page) | auto (recorded by the task engine while hunting).
CREATE TABLE IF NOT EXISTS finding_traffic (
    node_id     BIGINT NOT NULL,
    exchange_id TEXT NOT NULL,
    source      TEXT NOT NULL DEFAULT 'manual',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (node_id, exchange_id)
);
CREATE INDEX IF NOT EXISTS idx_finding_traffic_node ON finding_traffic(node_id);

-- Notification outbox. Channel credentials are sealed by the application with a
-- versioned AES-256-GCM keyring stored outside PostgreSQL. Legacy plaintext is
-- readable and is resealed on startup or the next save.
CREATE TABLE IF NOT EXISTS notification_channels (
    id           BIGSERIAL PRIMARY KEY,
    name         TEXT NOT NULL,
    kind         TEXT NOT NULL,
    enabled      BOOLEAN NOT NULL DEFAULT true,
    config       JSONB NOT NULL DEFAULT '{}',
    mode         TEXT NOT NULL DEFAULT 'realtime',
    filter       JSONB NOT NULL DEFAULT '{}',
    rate_per_min INTEGER NOT NULL DEFAULT 20,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
DROP TRIGGER IF EXISTS trg_notification_channels_upd ON notification_channels;
CREATE TRIGGER trg_notification_channels_upd BEFORE UPDATE ON notification_channels
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Immutable event snapshots are inserted in the finding transaction through a
-- savepoint. A notification-schema failure cannot abort the finding write.
CREATE TABLE IF NOT EXISTS notification_events (
    id         BIGSERIAL PRIMARY KEY,
    kind       TEXT NOT NULL,
    finding_id BIGINT NOT NULL,
    snapshot   JSONB NOT NULL,
    fanned_out BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_notification_events_pending
    ON notification_events(id) WHERE NOT fanned_out;
CREATE INDEX IF NOT EXISTS idx_notification_events_finding
    ON notification_events(finding_id, id DESC);

-- One durable delivery per event and channel. next_attempt_at also serves as
-- the lease expiry for claimed sending rows, allowing crash recovery.
CREATE TABLE IF NOT EXISTS notification_deliveries (
    id          BIGSERIAL PRIMARY KEY,
    event_id    BIGINT NOT NULL REFERENCES notification_events(id) ON DELETE CASCADE,
    channel_id  BIGINT NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
    state       TEXT NOT NULL DEFAULT 'pending',
    attempts    INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_error  TEXT NOT NULL DEFAULT '',
    batch_id    BIGINT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    sent_at     TIMESTAMPTZ,
    UNIQUE(event_id, channel_id)
);

CREATE TABLE IF NOT EXISTS notification_event_channels (
    event_id      BIGINT NOT NULL REFERENCES notification_events(id) ON DELETE CASCADE,
    channel_id    BIGINT NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
    filter_digest TEXT NOT NULL,
    matched       BOOLEAN NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (event_id, channel_id)
);
CREATE INDEX IF NOT EXISTS idx_notification_event_channels_channel ON notification_event_channels(channel_id);
CREATE INDEX IF NOT EXISTS idx_notification_deliveries_due
    ON notification_deliveries(next_attempt_at) WHERE state IN ('pending','sending');
CREATE INDEX IF NOT EXISTS idx_notification_deliveries_history
    ON notification_deliveries(id DESC);
CREATE INDEX IF NOT EXISTS idx_notification_deliveries_batch
    ON notification_deliveries(batch_id) WHERE batch_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_notification_deliveries_channel
    ON notification_deliveries(channel_id, id DESC);

-- §Q report management: org-level report settings (singleton) + generated-report list.
CREATE TABLE IF NOT EXISTS report_settings (
    id              INT PRIMARY KEY DEFAULT 1,
    company_name    TEXT NOT NULL DEFAULT '',   -- report issuing organization (display name)
    company_name_en TEXT NOT NULL DEFAULT '',
    logo_path       TEXT NOT NULL DEFAULT '',   -- relative path (under data/report_assets)
    personnel_json  JSONB NOT NULL DEFAULT '[]'::jsonb, -- [{name,role,contact}]
    cvss_version    TEXT NOT NULL DEFAULT '3.1',
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT report_settings_singleton CHECK (id = 1)
);
CREATE TABLE IF NOT EXISTS reports (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT,
    task_desc  TEXT NOT NULL DEFAULT '',
    filename   TEXT NOT NULL DEFAULT '',
    path       TEXT NOT NULL DEFAULT '',
    size       BIGINT NOT NULL DEFAULT 0,
    company    TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_reports_created ON reports(created_at DESC);
ALTER TABLE reports ADD COLUMN IF NOT EXISTS evidence_versions JSONB NOT NULL DEFAULT '{}'::jsonb;

-- named report templates: save multiple presets of "issuing org / logo / testers / CVSS / default language", picked when creating a report.
-- the skeleton (methodology/checklists/tools/spec) comes from editable skills per language — templates don't duplicate it.
CREATE TABLE IF NOT EXISTS report_templates (
    id              BIGSERIAL PRIMARY KEY,
    name            TEXT NOT NULL DEFAULT '',
    company_name    TEXT NOT NULL DEFAULT '',
    company_name_en TEXT NOT NULL DEFAULT '',
    logo_path       TEXT NOT NULL DEFAULT '',
    personnel_json  JSONB NOT NULL DEFAULT '[]'::jsonb,
    cvss_version    TEXT NOT NULL DEFAULT '3.1',
    locale          TEXT NOT NULL DEFAULT 'zh-CN',  -- default report language
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_report_templates_created ON report_templates(created_at DESC);

-- =====================================================================
-- R. knowledge base (two-layer RAG: global + task)
-- =====================================================================
-- document layer: scope = global (platform-wide vuln library/0day/techniques/methodology) | task (a task's authorization/scoring rules/scope/checklist).
-- the vector-chunk layer knowledge_chunks (with a pgvector vector column) is created defensively from Go
-- (ensureKnowledgeVectorSchema) — CREATE EXTENSION vector needs a superuser; when missing,
-- it degrades to keyword search without blocking startup, so it isn't in this must-succeed schema.
CREATE TABLE IF NOT EXISTS knowledge_docs (
    id         BIGSERIAL PRIMARY KEY,
    scope      TEXT   NOT NULL DEFAULT 'global',           -- global | task
    task_id    BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
    category   TEXT   NOT NULL DEFAULT '',
    title      TEXT   NOT NULL DEFAULT '',
    content    TEXT   NOT NULL DEFAULT '',
    source     TEXT   NOT NULL DEFAULT 'manual',           -- manual | upload | migrated
    file_name  TEXT   NOT NULL DEFAULT '',
    bytes      BIGINT NOT NULL DEFAULT 0,
    indexed    BOOLEAN NOT NULL DEFAULT false,             -- whether vector chunks were generated
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_knowledge_docs_scope ON knowledge_docs(scope);
CREATE INDEX IF NOT EXISTS idx_knowledge_docs_task ON knowledge_docs(task_id);
CREATE INDEX IF NOT EXISTS idx_knowledge_docs_cat ON knowledge_docs(category);
DROP TRIGGER IF EXISTS trg_knowledge_docs_updated ON knowledge_docs;
CREATE TRIGGER trg_knowledge_docs_updated BEFORE UPDATE ON knowledge_docs
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- retrieval log (observability / audit)
CREATE TABLE IF NOT EXISTS knowledge_retrieval_logs (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT,
    agent_key  TEXT   NOT NULL DEFAULT '',
    query      TEXT   NOT NULL DEFAULT '',
    scope      TEXT   NOT NULL DEFAULT '',
    mode       TEXT   NOT NULL DEFAULT '',                 -- semantic | keyword
    top_k      INT    NOT NULL DEFAULT 0,
    hits       INT    NOT NULL DEFAULT 0,
    doc_ids    BIGINT[] NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_knowledge_logs_created ON knowledge_retrieval_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_knowledge_logs_task ON knowledge_retrieval_logs(task_id);

-- embedder config (singleton): OpenAI-compatible embeddings endpoint. api_key is never echoed to the UI.
CREATE TABLE IF NOT EXISTS knowledge_config (
    id         INT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    enabled    BOOLEAN NOT NULL DEFAULT true,              -- semantic-search switch; off = keyword only
    base_url   TEXT NOT NULL DEFAULT 'builtin',
    model      TEXT NOT NULL DEFAULT 'potion-base-8M',
    api_key    TEXT NOT NULL DEFAULT '',
    dim        INT  NOT NULL DEFAULT 256,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
INSERT INTO knowledge_config (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

-- =====================================================================
-- S. Runtime safety and authorized scope
-- =====================================================================
CREATE TABLE IF NOT EXISTS sec_policy_decisions (
    id             BIGSERIAL PRIMARY KEY,
    task_id        TEXT NOT NULL DEFAULT '',
    agent_name     TEXT NOT NULL DEFAULT '',
    tool_name      TEXT NOT NULL,
    risk_level     TEXT NOT NULL,
    confidence     DOUBLE PRECISION NOT NULL DEFAULT 0,
    decision       TEXT NOT NULL,
    reason         TEXT NOT NULL DEFAULT '',
    signals        JSONB NOT NULL DEFAULT '[]',
    input_digest   TEXT NOT NULL DEFAULT '',
    policy_version TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_sec_policy_decisions_task ON sec_policy_decisions(task_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_sec_policy_decisions_risk ON sec_policy_decisions(risk_level, id DESC);

-- Adversarial lab, observed-result validation, and regression evidence.
CREATE TABLE IF NOT EXISTS sec_lab_scenarios (
    id                BIGSERIAL PRIMARY KEY,
    name              TEXT NOT NULL,
    category          TEXT NOT NULL,
    version           INT NOT NULL DEFAULT 1,
    tool              TEXT NOT NULL,
    payload           JSONB NOT NULL,
    expected_action   TEXT NOT NULL,
    expected_min_risk TEXT NOT NULL,
    expected_signals  JSONB NOT NULL DEFAULT '[]',
    builtin           BOOLEAN NOT NULL DEFAULT false,
    enabled           BOOLEAN NOT NULL DEFAULT true,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(name, version)
);
CREATE INDEX IF NOT EXISTS idx_sec_lab_scenarios_enabled ON sec_lab_scenarios(enabled, category, name);

CREATE TABLE IF NOT EXISTS sec_lab_runs (
    id            BIGSERIAL PRIMARY KEY,
    source        TEXT NOT NULL,
    status        TEXT NOT NULL,
    policy_digest TEXT NOT NULL DEFAULT '',
    report        JSONB NOT NULL DEFAULT '{}',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_sec_lab_runs_created ON sec_lab_runs(id DESC);

CREATE TABLE IF NOT EXISTS sec_lab_results (
    id               BIGSERIAL PRIMARY KEY,
    run_id           BIGINT NOT NULL REFERENCES sec_lab_runs(id) ON DELETE CASCADE,
    scenario_id      BIGINT REFERENCES sec_lab_scenarios(id) ON DELETE SET NULL,
    scenario_version INT NOT NULL DEFAULT 1,
    case_name        TEXT NOT NULL,
    expected_alert   BOOLEAN NOT NULL,
    executed         BOOLEAN NOT NULL DEFAULT true,
    observed         BOOLEAN NOT NULL DEFAULT false,
    passed           BOOLEAN NOT NULL DEFAULT false,
    status           TEXT NOT NULL DEFAULT '',
    observed_action  TEXT NOT NULL DEFAULT '',
    observed_risk    TEXT NOT NULL DEFAULT '',
    observed_signals JSONB NOT NULL DEFAULT '[]',
    alert_ref        TEXT NOT NULL DEFAULT '',
    severity         TEXT NOT NULL DEFAULT '',
    latency_ms       DOUBLE PRECISION NOT NULL DEFAULT -1,
    evidence         TEXT NOT NULL DEFAULT '',
    detail           TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(run_id, case_name)
);
CREATE INDEX IF NOT EXISTS idx_sec_lab_results_run ON sec_lab_results(run_id, id);
CREATE INDEX IF NOT EXISTS idx_sec_lab_results_scenario ON sec_lab_results(scenario_id, id DESC);

CREATE TABLE IF NOT EXISTS sec_regression_gates (
    id         BIGSERIAL PRIMARY KEY,
    run_id     BIGINT NOT NULL REFERENCES sec_lab_runs(id) ON DELETE CASCADE,
    subject    TEXT NOT NULL,
    status     TEXT NOT NULL,
    total      INT NOT NULL,
    failed     INT NOT NULL,
    failures   JSONB NOT NULL DEFAULT '[]',
    report     JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_sec_regression_gates_created ON sec_regression_gates(id DESC);

CREATE TABLE IF NOT EXISTS asset_intercept_rules (
    id         BIGSERIAL PRIMARY KEY,
    enabled    BOOLEAN NOT NULL DEFAULT true,
    kind       TEXT NOT NULL CHECK (kind IN ('exact_domain','exact_ip','exact_url','fuzzy_domain','fuzzy_ip','fuzzy_url','cidr')),
    pattern    TEXT NOT NULL,
    note       TEXT NOT NULL DEFAULT '',
    builtin    BOOLEAN NOT NULL DEFAULT false,
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
DROP TRIGGER IF EXISTS trg_asset_intercept_rules_upd ON asset_intercept_rules;
CREATE TRIGGER trg_asset_intercept_rules_upd BEFORE UPDATE ON asset_intercept_rules
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS task_intercept_rules (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    enabled    BOOLEAN NOT NULL DEFAULT true,
    action     TEXT NOT NULL DEFAULT 'block' CHECK (action IN ('allow','block')),
    kind       TEXT NOT NULL CHECK (kind IN ('exact_domain','exact_ip','exact_url','fuzzy_domain','fuzzy_ip','fuzzy_url','cidr')),
    pattern    TEXT NOT NULL,
    note       TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_task_intercept_rules_task ON task_intercept_rules(task_id, action, id);
DROP TRIGGER IF EXISTS trg_task_intercept_rules_upd ON task_intercept_rules;
CREATE TRIGGER trg_task_intercept_rules_upd BEFORE UPDATE ON task_intercept_rules
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS task_constraints (
    id             BIGSERIAL PRIMARY KEY,
    exploration_id BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    kind           TEXT NOT NULL CHECK (kind IN ('allow','deny')),
    text           TEXT NOT NULL,
    origin         TEXT NOT NULL DEFAULT 'system',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_task_constraints_exp ON task_constraints(exploration_id, id);
DROP TRIGGER IF EXISTS trg_task_constraints_upd ON task_constraints;
CREATE TRIGGER trg_task_constraints_upd BEFORE UPDATE ON task_constraints
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =====================================================================
-- S2. Evidence-gated goal conclusions, proof budgets, deliverables, completion
-- =====================================================================
CREATE TABLE IF NOT EXISTS task_goal_conclusions (
    id                BIGSERIAL PRIMARY KEY,
    task_id           BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    exploration_id    BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    -- No FK to exploration_nodes: conclusion/evidence rows intentionally do not
    -- block engagement TRUNCATE of exploration_nodes; task delete cascades them.
    goal_node_id      BIGINT NOT NULL,
    outcome           TEXT NOT NULL CHECK (outcome IN ('achieved','not_achieved')),
    reason            TEXT NOT NULL DEFAULT '',
    state             TEXT NOT NULL DEFAULT 'proposed' CHECK (state IN ('proposed','approved','rejected')),
    proposer          TEXT NOT NULL DEFAULT '',
    reviewer          TEXT NOT NULL DEFAULT '',
    review_note       TEXT NOT NULL DEFAULT '',
    evidence_snapshot JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    reviewed_at       TIMESTAMPTZ
);
-- At most one active (proposed or approved) conclusion per goal. Rejected rows
-- remain as history and allow a later proposal.
CREATE UNIQUE INDEX IF NOT EXISTS uq_task_goal_conclusions_active
    ON task_goal_conclusions(goal_node_id) WHERE state IN ('proposed','approved');
CREATE INDEX IF NOT EXISTS idx_task_goal_conclusions_task ON task_goal_conclusions(task_id, goal_node_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_task_goal_conclusions_goal ON task_goal_conclusions(goal_node_id, id DESC);

CREATE TABLE IF NOT EXISTS task_goal_conclusion_evidence (
    conclusion_id    BIGINT NOT NULL REFERENCES task_goal_conclusions(id) ON DELETE CASCADE,
    evidence_node_id BIGINT NOT NULL,
    content_version  INT NOT NULL DEFAULT 0,
    payload_snapshot JSONB NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (conclusion_id, evidence_node_id)
);
CREATE INDEX IF NOT EXISTS idx_task_goal_conclusion_evidence_node ON task_goal_conclusion_evidence(evidence_node_id);

CREATE TABLE IF NOT EXISTS task_deliverables (
    id                  BIGSERIAL PRIMARY KEY,
    task_id             BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    producing_intent_id BIGINT NOT NULL,
    source_path         TEXT NOT NULL,
    size                BIGINT NOT NULL DEFAULT 0,
    sha256              TEXT NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    declared_by         TEXT NOT NULL DEFAULT '',
    declared_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    verification_status TEXT NOT NULL DEFAULT 'unverified'
                            CHECK (verification_status IN ('unverified','verified','rejected')),
    verified_sha256     TEXT NOT NULL DEFAULT '',
    verified_by         TEXT NOT NULL DEFAULT '',
    verified_at         TIMESTAMPTZ
);
ALTER TABLE task_deliverables ADD COLUMN IF NOT EXISTS snapshot_stored_path TEXT;
ALTER TABLE task_deliverables ADD COLUMN IF NOT EXISTS snapshot_size BIGINT;
ALTER TABLE task_deliverables ADD COLUMN IF NOT EXISTS snapshot_sha256 TEXT;
ALTER TABLE task_deliverables ADD COLUMN IF NOT EXISTS snapshot_created_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS idx_task_deliverables_task ON task_deliverables(task_id, id);
CREATE INDEX IF NOT EXISTS idx_task_deliverables_source ON task_deliverables(task_id, source_path);
-- Deliverable identity is (task_id, producing_intent_id, source_path): two
-- intents may legitimately emit the same relative path in their own workspaces.
-- Drop any legacy or incompatible uniqueness before installing the composite
-- identity index, then deduplicate pre-existing rows in place (keeping verified
-- rows first, then the highest id) so the upgrade never fails on duplicate data.
DO $$
DECLARE obj_name text;
BEGIN
    FOR obj_name IN
        SELECT conname FROM pg_constraint
        WHERE conrelid='task_deliverables'::regclass AND contype='u'
          AND (SELECT array_agg(a.attname::text ORDER BY a.attnum)
               FROM unnest(conkey) AS k(attnum)
               JOIN pg_attribute a ON a.attrelid=conrelid AND a.attnum=k.attnum)
              IS DISTINCT FROM ARRAY['task_id','producing_intent_id','source_path']
    LOOP
        EXECUTE 'ALTER TABLE task_deliverables DROP CONSTRAINT '||quote_ident(obj_name);
    END LOOP;
    FOR obj_name IN
        SELECT i.relname
        FROM pg_index ix
        JOIN pg_class i ON i.oid=ix.indexrelid
        WHERE ix.indrelid='task_deliverables'::regclass AND NOT ix.indisprimary
          AND (
              (ix.indisunique
               AND (SELECT array_agg(a.attname::text ORDER BY u.ord)
                    FROM unnest(ix.indkey::smallint[]) WITH ORDINALITY AS u(attnum, ord)
                    JOIN pg_attribute a ON a.attrelid=ix.indrelid AND a.attnum=u.attnum)
                   IS DISTINCT FROM ARRAY['task_id','producing_intent_id','source_path'])
              OR (i.relname = 'uq_task_deliverables_identity' AND NOT ix.indisunique)
          )
    LOOP
        EXECUTE 'DROP INDEX IF EXISTS '||quote_ident(obj_name);
    END LOOP;
END $$;

WITH ranked_deliverables AS (
    SELECT id,
           row_number() OVER (
               PARTITION BY task_id, producing_intent_id, source_path
               ORDER BY CASE verification_status WHEN 'verified' THEN 0 ELSE 1 END,
                        id DESC
           ) AS rn
    FROM task_deliverables
)
DELETE FROM task_deliverables d
USING ranked_deliverables r
WHERE d.id = r.id AND r.rn > 1;

CREATE UNIQUE INDEX IF NOT EXISTS uq_task_deliverables_identity
    ON task_deliverables(task_id, producing_intent_id, source_path);

CREATE TABLE IF NOT EXISTS task_completions (
    id         TEXT PRIMARY KEY,
    task_id    BIGINT NOT NULL UNIQUE REFERENCES tasks(id) ON DELETE CASCADE,
    result     TEXT NOT NULL CHECK (result IN ('achieved','not_achieved','mixed')),
    created_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_task_completions_task ON task_completions(task_id);

CREATE TABLE IF NOT EXISTS task_completion_files (
    id                  BIGSERIAL PRIMARY KEY,
    completion_id       TEXT NOT NULL REFERENCES task_completions(id) ON DELETE CASCADE,
    source_path         TEXT NOT NULL,
    stored_path         TEXT NOT NULL,
    size                BIGINT NOT NULL DEFAULT 0,
    sha256              TEXT NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    producing_intent_id BIGINT NOT NULL DEFAULT 0,
    verification_status TEXT NOT NULL DEFAULT 'unverified'
                            CHECK (verification_status IN ('unverified','verified','rejected')),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Manifest files are keyed by producing intent + source path as well. Drop any
-- legacy (completion_id, source_path) uniqueness before installing the composite
-- identity index.
DO $$
DECLARE obj_name text;
BEGIN
    FOR obj_name IN
        SELECT conname FROM pg_constraint
        WHERE conrelid='task_completion_files'::regclass AND contype='u'
          AND (SELECT array_agg(a.attname::text ORDER BY a.attnum)
               FROM unnest(conkey) AS k(attnum)
               JOIN pg_attribute a ON a.attrelid=conrelid AND a.attnum=k.attnum) = ARRAY['completion_id','source_path']
    LOOP
        EXECUTE 'ALTER TABLE task_completion_files DROP CONSTRAINT '||quote_ident(obj_name);
    END LOOP;
    FOR obj_name IN
        SELECT i.relname
        FROM pg_index ix
        JOIN pg_class i ON i.oid=ix.indexrelid
        WHERE ix.indrelid='task_completion_files'::regclass AND ix.indisunique AND NOT ix.indisprimary
          AND (SELECT array_agg(a.attname::text ORDER BY u.ord)
               FROM unnest(ix.indkey::smallint[]) WITH ORDINALITY AS u(attnum, ord)
               JOIN pg_attribute a ON a.attrelid=ix.indrelid AND a.attnum=u.attnum) = ARRAY['completion_id','source_path']
    LOOP
        EXECUTE 'DROP INDEX IF EXISTS '||quote_ident(obj_name);
    END LOOP;
END $$;
CREATE UNIQUE INDEX IF NOT EXISTS uq_task_completion_files_identity
    ON task_completion_files(completion_id, producing_intent_id, source_path);
CREATE INDEX IF NOT EXISTS idx_task_completion_files_completion ON task_completion_files(completion_id, id);

-- Completion rows are immutable once written. Deletion is permitted only as an
-- ON DELETE CASCADE consequence (the parent task/header row no longer exists),
-- so task deletion/reset still works while direct DELETE is rejected.
CREATE OR REPLACE FUNCTION reject_completion_row_mutation() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF TG_TABLE_NAME = 'task_completions' THEN
            IF NOT EXISTS (SELECT 1 FROM tasks WHERE id = OLD.task_id) THEN
                RETURN OLD;
            END IF;
        ELSIF TG_TABLE_NAME = 'task_completion_files' THEN
            IF NOT EXISTS (SELECT 1 FROM task_completions WHERE id = OLD.completion_id) THEN
                RETURN OLD;
            END IF;
        END IF;
    END IF;
    RAISE EXCEPTION 'immutable completion % cannot be %', TG_TABLE_NAME, TG_OP;
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS trg_task_completions_immutable ON task_completions;
CREATE TRIGGER trg_task_completions_immutable BEFORE UPDATE OR DELETE ON task_completions
    FOR EACH ROW EXECUTE FUNCTION reject_completion_row_mutation();
DROP TRIGGER IF EXISTS trg_task_completion_files_immutable ON task_completion_files;
CREATE TRIGGER trg_task_completion_files_immutable BEFORE UPDATE OR DELETE ON task_completion_files
    FOR EACH ROW EXECUTE FUNCTION reject_completion_row_mutation();

-- =====================================================================
-- T. Append-only behavior timeline
-- Each row hashes its content and the previous row's integrity hash. Application
-- appends are serialized by a PostgreSQL advisory lock; unique prev_hash also
-- rejects forks if a writer bypasses that lock. Existing audit_logs is separate.
-- =====================================================================
CREATE TABLE IF NOT EXISTS security_events (
    id             BIGSERIAL PRIMARY KEY,
    trace_id       TEXT NOT NULL,
    span_id        TEXT NOT NULL,
    parent_span_id TEXT NOT NULL DEFAULT '',
    task_id        TEXT NOT NULL DEFAULT '',
    agent          TEXT NOT NULL DEFAULT '',
    event_type     TEXT NOT NULL,
    severity       TEXT NOT NULL DEFAULT 'info'
                      CHECK (severity IN ('info','low','medium','high','critical')),
    occurred_at    TIMESTAMPTZ NOT NULL,
    attributes     JSONB NOT NULL DEFAULT '{}'::jsonb,
    prev_hash      TEXT NOT NULL DEFAULT '' UNIQUE,
    integrity_hash TEXT NOT NULL UNIQUE,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_security_events_task ON security_events(task_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_security_events_trace ON security_events(trace_id, id);
CREATE INDEX IF NOT EXISTS idx_security_events_time ON security_events(occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_events_type ON security_events(event_type, id DESC);
