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
