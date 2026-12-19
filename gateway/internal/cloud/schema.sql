-- AgentGate Cloud control-plane schema. Applied at every start, so each
-- statement must be safe to repeat.
--
-- Every table carries workspace_id: there is one workspace today, and the
-- column is what lets more be added without reshaping these tables.

CREATE TABLE IF NOT EXISTS workspaces (
    id         text        PRIMARY KEY,
    name       text        NOT NULL,
    kind       text        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS projects (
    id           text        PRIMARY KEY,
    workspace_id text        NOT NULL REFERENCES workspaces (id),
    name         text        NOT NULL,
    description  text        NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL,
    updated_at   timestamptz NOT NULL
);

CREATE TABLE IF NOT EXISTS policies (
    id                 text        PRIMARY KEY,
    workspace_id       text        NOT NULL REFERENCES workspaces (id),
    name               text        NOT NULL,
    description        text        NOT NULL DEFAULT '',
    allowed_operations text[]      NOT NULL DEFAULT '{}',
    allowed_resources  text[]      NOT NULL DEFAULT '{}',
    deny_operations    text[]      NOT NULL DEFAULT '{}',
    max_rate           integer     NOT NULL DEFAULT 0 CHECK (max_rate >= 0),
    created_at         timestamptz NOT NULL,
    updated_at         timestamptz NOT NULL
);

-- token is the bearer token of the node's decision feed. It is stored as
-- given because this service has to present it to the node.
CREATE TABLE IF NOT EXISTS nodes (
    id              text        PRIMARY KEY,
    workspace_id    text        NOT NULL REFERENCES workspaces (id),
    name            text        NOT NULL,
    url             text        NOT NULL,
    deployment      text        NOT NULL,
    token           text        NOT NULL DEFAULT '',
    status          text        NOT NULL DEFAULT 'unknown',
    feed            text        NOT NULL DEFAULT 'unknown',
    checks          jsonb,
    status_detail   text        NOT NULL DEFAULT '',
    last_checked_at timestamptz,
    created_at      timestamptz NOT NULL,
    updated_at      timestamptz NOT NULL
);

-- The foreign keys are what make "delete a project, policy or node that
-- agents still use" fail instead of leaving agents pointing at nothing.
CREATE TABLE IF NOT EXISTS agents (
    id           text        PRIMARY KEY,
    workspace_id text        NOT NULL REFERENCES workspaces (id),
    project_id   text        NOT NULL REFERENCES projects (id),
    name         text        NOT NULL,
    agent_id     text        NOT NULL,
    task         text        NOT NULL DEFAULT '',
    framework    text        NOT NULL,
    enforcement  text        NOT NULL,
    deployment   text,
    node_id      text        REFERENCES nodes (id),
    policy_id    text        REFERENCES policies (id),
    created_at   timestamptz NOT NULL,
    updated_at   timestamptz NOT NULL,
    UNIQUE (workspace_id, agent_id)
);

CREATE INDEX IF NOT EXISTS agents_project ON agents (project_id);
CREATE INDEX IF NOT EXISTS agents_node ON agents (node_id);
CREATE INDEX IF NOT EXISTS agents_policy ON agents (policy_id);

-- Version metadata and Tenure defaults on existing agent tables.
ALTER TABLE agents ADD COLUMN IF NOT EXISTS model               text             NOT NULL DEFAULT '';
ALTER TABLE agents ADD COLUMN IF NOT EXISTS prompt_sha          text             NOT NULL DEFAULT '';
ALTER TABLE agents ADD COLUMN IF NOT EXISTS tools_sha           text             NOT NULL DEFAULT '';
ALTER TABLE agents ADD COLUMN IF NOT EXISTS tenure_alpha        double precision NOT NULL DEFAULT 0.05;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS risk_hold_threshold double precision NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS agent_categories (
    workspace_id text             NOT NULL REFERENCES workspaces (id),
    agent_ref    text             NOT NULL REFERENCES agents (id) ON DELETE CASCADE,
    category     text             NOT NULL,
    eps          double precision NOT NULL CHECK (eps > 0 AND eps < 1),
    frozen       boolean          NOT NULL DEFAULT false,
    audit_rate   double precision NOT NULL DEFAULT 0.1 CHECK (audit_rate >= 0 AND audit_rate <= 1),
    tools        text[]           NOT NULL DEFAULT '{}',
    created_at   timestamptz      NOT NULL,
    updated_at   timestamptz      NOT NULL,
    PRIMARY KEY (workspace_id, agent_ref, category)
);

CREATE TABLE IF NOT EXISTS qualifications (
    workspace_id text             NOT NULL REFERENCES workspaces (id),
    agent_ref    text             NOT NULL REFERENCES agents (id) ON DELETE CASCADE,
    version_key  text             NOT NULL,
    category     text             NOT NULL,
    eps          double precision NOT NULL,
    alpha        double precision NOT NULL,
    tier         text             NOT NULL,
    cycle        integer          NOT NULL DEFAULT 0,
    n            integer          NOT NULL DEFAULT 0,
    k            integer          NOT NULL DEFAULT 0,
    audit_n      integer          NOT NULL DEFAULT 0,
    audit_k      integer          NOT NULL DEFAULT 0,
    history      jsonb            NOT NULL DEFAULT '[]'::jsonb,
    updated_at   timestamptz      NOT NULL,
    PRIMARY KEY (workspace_id, agent_ref, version_key, category)
);

-- Append-only evidence log. Unique on observation_id per (agent, version_key,
-- category) so a verifier label can never be counted twice.
CREATE TABLE IF NOT EXISTS evidence (
    id             text        PRIMARY KEY,
    workspace_id   text        NOT NULL REFERENCES workspaces (id),
    agent_ref      text        NOT NULL REFERENCES agents (id) ON DELETE CASCADE,
    version_key    text        NOT NULL,
    category       text        NOT NULL,
    observation_id text        NOT NULL,
    stream         text        NOT NULL CHECK (stream IN ('observe', 'audit')),
    failed         boolean     NOT NULL,
    source         text        NOT NULL DEFAULT '',
    note           text        NOT NULL DEFAULT '',
    recorded_at    timestamptz NOT NULL,
    UNIQUE (workspace_id, agent_ref, version_key, category, observation_id)
);

CREATE INDEX IF NOT EXISTS evidence_lookup ON evidence (workspace_id, agent_ref, version_key, recorded_at DESC);

CREATE TABLE IF NOT EXISTS approvals (
    id           text             PRIMARY KEY,
    workspace_id text             NOT NULL REFERENCES workspaces (id),
    agent_id     text             NOT NULL,
    decision_id  text             NOT NULL DEFAULT '',
    tool_name    text             NOT NULL,
    category     text             NOT NULL DEFAULT '',
    args_sha256  text             NOT NULL,
    arguments    jsonb,
    task_id      text             NOT NULL DEFAULT '',
    reasoning    text             NOT NULL DEFAULT '',
    risk_score   double precision,
    status            text             NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
    reviewer          text             NOT NULL DEFAULT '',
    note              text             NOT NULL DEFAULT '',
    delivery_status   text             NOT NULL DEFAULT 'not_applicable' CHECK (delivery_status IN ('not_applicable', 'pending', 'delivered', 'failed')),
    delivery_attempts integer          NOT NULL DEFAULT 0,
    delivery_error    text             NOT NULL DEFAULT '',
    delivered_at      timestamptz,
    created_at        timestamptz      NOT NULL,
    resolved_at       timestamptz
);

CREATE INDEX IF NOT EXISTS approvals_status ON approvals (workspace_id, status, created_at DESC);

CREATE TABLE IF NOT EXISTS task_runs (
    id                 text        PRIMARY KEY,
    workspace_id       text        NOT NULL REFERENCES workspaces (id),
    agent_id           text        NOT NULL,
    contract_id        text        NOT NULL DEFAULT '',
    category           text        NOT NULL,
    title              text        NOT NULL,
    status             text        NOT NULL CHECK (status IN ('verified', 'failed', 'escalated', 'reconciled', 'pending')),
    outcome_verified   boolean     NOT NULL DEFAULT false,
    unintended_changes integer     NOT NULL DEFAULT 0,
    human_reviews      integer     NOT NULL DEFAULT 0,
    autonomous         boolean     NOT NULL DEFAULT false,
    authority          jsonb       NOT NULL DEFAULT '{}'::jsonb,
    changes            jsonb       NOT NULL DEFAULT '[]'::jsonb,
    verification       jsonb       NOT NULL DEFAULT '{}'::jsonb,
    steps              jsonb       NOT NULL DEFAULT '[]'::jsonb,
    created_at         timestamptz NOT NULL,
    updated_at         timestamptz NOT NULL
);

CREATE INDEX IF NOT EXISTS task_runs_created ON task_runs (workspace_id, created_at DESC);
