package cloud

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed schema.sql
var schemaSQL string

// PostgresStore is the durable store.
type PostgresStore struct {
	pool      *pgxpool.Pool
	workspace Workspace
}

// migrationLock serializes schema setup across replicas starting together.
const migrationLock = 0x6167636c6f7564 // "agcloud"

// OpenPostgres connects, applies the schema and makes sure the default
// workspace exists.
func OpenPostgres(ctx context.Context, dsn string) (*PostgresStore, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, err
	}
	s := &PostgresStore{pool: pool}
	if err := s.migrate(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return s, nil
}

func (s *PostgresStore) migrate(ctx context.Context) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", int64(migrationLock)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, schemaSQL); err != nil {
		return fmt.Errorf("apply schema: %w", err)
	}
	err = tx.QueryRow(ctx, "SELECT id, name, kind FROM workspaces ORDER BY created_at, id LIMIT 1").
		Scan(&s.workspace.ID, &s.workspace.Name, &s.workspace.Kind)
	if errors.Is(err, pgx.ErrNoRows) {
		s.workspace = Workspace{ID: newID(), Name: defaultWorkspaceName, Kind: defaultWorkspaceKind}
		_, err = tx.Exec(ctx, "INSERT INTO workspaces (id, name, kind) VALUES ($1, $2, $3)",
			s.workspace.ID, s.workspace.Name, s.workspace.Kind)
	}
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *PostgresStore) Workspace(context.Context) (Workspace, error) { return s.workspace, nil }
func (s *PostgresStore) Ping(ctx context.Context) error               { return s.pool.Ping(ctx) }
func (s *PostgresStore) Close()                                       { s.pool.Close() }

// pgErr maps constraint failures onto the store's errors. onForeignKey is
// what a foreign-key violation means for the statement that ran.
func pgErr(err error, onForeignKey error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		switch pe.Code {
		case "23505": // unique_violation
			if pe.ConstraintName == "agents_workspace_id_agent_id_key" {
				return ErrAgentIDTaken
			}
		case "23503": // foreign_key_violation
			return onForeignKey
		}
	}
	return err
}

// exec runs a statement that must touch exactly one row.
func (s *PostgresStore) exec(ctx context.Context, onForeignKey error, sql string, args ...any) error {
	tag, err := s.pool.Exec(ctx, sql, args...)
	if err != nil {
		return pgErr(err, onForeignKey)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func one[T any](rows pgx.Rows, err error, scan func(pgx.Row) (T, error)) (T, error) {
	all, err := many(rows, err, scan)
	var zero T
	switch {
	case err != nil:
		return zero, err
	case len(all) == 0:
		return zero, ErrNotFound
	}
	return all[0], nil
}

func many[T any](rows pgx.Rows, err error, scan func(pgx.Row) (T, error)) ([]T, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------- projects

const projectSelect = `SELECT p.id, p.name, p.description, p.created_at, p.updated_at,
       (SELECT count(*) FROM agents a WHERE a.project_id = p.id)
  FROM projects p WHERE p.workspace_id = $1`

func scanProject(r pgx.Row) (Project, error) {
	var p Project
	err := r.Scan(&p.ID, &p.Name, &p.Description, &p.CreatedAt, &p.UpdatedAt, &p.AgentCount)
	p.CreatedAt, p.UpdatedAt = p.CreatedAt.UTC(), p.UpdatedAt.UTC()
	return p, err
}

func (s *PostgresStore) Projects(ctx context.Context) ([]Project, error) {
	rows, err := s.pool.Query(ctx, projectSelect+" ORDER BY p.created_at, p.id", s.workspace.ID)
	return many(rows, err, scanProject)
}

func (s *PostgresStore) Project(ctx context.Context, id string) (Project, error) {
	rows, err := s.pool.Query(ctx, projectSelect+" AND p.id = $2", s.workspace.ID, id)
	return one(rows, err, scanProject)
}

func (s *PostgresStore) CreateProject(ctx context.Context, p Project) error {
	return s.exec(ctx, ErrDangling, `INSERT INTO projects (id, workspace_id, name, description, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6)`, p.ID, s.workspace.ID, p.Name, p.Description, p.CreatedAt, p.UpdatedAt)
}

func (s *PostgresStore) UpdateProject(ctx context.Context, p Project) error {
	return s.exec(ctx, ErrDangling, `UPDATE projects SET name = $3, description = $4, updated_at = $5
		WHERE workspace_id = $1 AND id = $2`, s.workspace.ID, p.ID, p.Name, p.Description, p.UpdatedAt)
}

func (s *PostgresStore) DeleteProject(ctx context.Context, id string) error {
	return s.exec(ctx, ErrInUse, "DELETE FROM projects WHERE workspace_id = $1 AND id = $2", s.workspace.ID, id)
}

// ------------------------------------------------------------------ agents

const agentSelect = `SELECT id, project_id, name, agent_id, task, framework, enforcement, deployment, node_id,
       policy_id, model, prompt_sha, tools_sha, created_at, updated_at
  FROM agents WHERE workspace_id = $1`

func scanAgent(r pgx.Row) (Agent, error) {
	var a Agent
	err := r.Scan(&a.ID, &a.ProjectID, &a.Name, &a.AgentID, &a.Task, &a.Framework, &a.Enforcement, &a.Deployment,
		&a.NodeID, &a.PolicyID, &a.Model, &a.PromptSHA, &a.ToolsSHA, &a.CreatedAt, &a.UpdatedAt)
	a.CreatedAt, a.UpdatedAt = a.CreatedAt.UTC(), a.UpdatedAt.UTC()
	return a, err
}

func (s *PostgresStore) Agents(ctx context.Context, projectID string) ([]Agent, error) {
	rows, err := s.pool.Query(ctx, agentSelect+" AND ($2 = '' OR project_id = $2) ORDER BY created_at, id",
		s.workspace.ID, projectID)
	return many(rows, err, scanAgent)
}

func (s *PostgresStore) Agent(ctx context.Context, id string) (Agent, error) {
	rows, err := s.pool.Query(ctx, agentSelect+" AND id = $2", s.workspace.ID, id)
	return one(rows, err, scanAgent)
}

func (s *PostgresStore) CreateAgent(ctx context.Context, a Agent) error {
	return s.exec(ctx, ErrDangling, `INSERT INTO agents (id, workspace_id, project_id, name, agent_id, task, framework,
		enforcement, deployment, node_id, policy_id, model, prompt_sha, tools_sha, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)`,
		a.ID, s.workspace.ID, a.ProjectID, a.Name, a.AgentID, a.Task, a.Framework, a.Enforcement, a.Deployment,
		a.NodeID, a.PolicyID, a.Model, a.PromptSHA, a.ToolsSHA, a.CreatedAt, a.UpdatedAt)
}

func (s *PostgresStore) UpdateAgent(ctx context.Context, a Agent) error {
	return s.exec(ctx, ErrDangling, `UPDATE agents SET project_id = $3, name = $4, agent_id = $5, task = $6,
		framework = $7, enforcement = $8, deployment = $9, node_id = $10, policy_id = $11,
		model = $12, prompt_sha = $13, tools_sha = $14, updated_at = $15
		WHERE workspace_id = $1 AND id = $2`,
		s.workspace.ID, a.ID, a.ProjectID, a.Name, a.AgentID, a.Task, a.Framework, a.Enforcement, a.Deployment,
		a.NodeID, a.PolicyID, a.Model, a.PromptSHA, a.ToolsSHA, a.UpdatedAt)
}

func (s *PostgresStore) DeleteAgent(ctx context.Context, id string) error {
	return s.exec(ctx, ErrInUse, "DELETE FROM agents WHERE workspace_id = $1 AND id = $2", s.workspace.ID, id)
}

// ---------------------------------------------------------------- policies

const policySelect = `SELECT p.id, p.name, p.description, p.allowed_operations, p.allowed_resources,
       p.deny_operations, p.max_rate, p.created_at, p.updated_at,
       (SELECT count(*) FROM agents a WHERE a.policy_id = p.id)
  FROM policies p WHERE p.workspace_id = $1`

func scanPolicy(r pgx.Row) (Policy, error) {
	var p Policy
	err := r.Scan(&p.ID, &p.Name, &p.Description, &p.AllowedOperations, &p.AllowedResources, &p.DenyOperations,
		&p.MaxRate, &p.CreatedAt, &p.UpdatedAt, &p.AgentCount)
	p.CreatedAt, p.UpdatedAt = p.CreatedAt.UTC(), p.UpdatedAt.UTC()
	return p, err
}

// list makes a nil slice an empty array: the columns are NOT NULL.
func list(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func (s *PostgresStore) Policies(ctx context.Context) ([]Policy, error) {
	rows, err := s.pool.Query(ctx, policySelect+" ORDER BY p.created_at, p.id", s.workspace.ID)
	return many(rows, err, scanPolicy)
}

func (s *PostgresStore) Policy(ctx context.Context, id string) (Policy, error) {
	rows, err := s.pool.Query(ctx, policySelect+" AND p.id = $2", s.workspace.ID, id)
	return one(rows, err, scanPolicy)
}

func (s *PostgresStore) CreatePolicy(ctx context.Context, p Policy) error {
	return s.exec(ctx, ErrDangling, `INSERT INTO policies (id, workspace_id, name, description, allowed_operations,
		allowed_resources, deny_operations, max_rate, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		p.ID, s.workspace.ID, p.Name, p.Description, list(p.AllowedOperations), list(p.AllowedResources),
		list(p.DenyOperations), p.MaxRate, p.CreatedAt, p.UpdatedAt)
}

func (s *PostgresStore) UpdatePolicy(ctx context.Context, p Policy) error {
	return s.exec(ctx, ErrDangling, `UPDATE policies SET name = $3, description = $4, allowed_operations = $5,
		allowed_resources = $6, deny_operations = $7, max_rate = $8, updated_at = $9
		WHERE workspace_id = $1 AND id = $2`,
		s.workspace.ID, p.ID, p.Name, p.Description, list(p.AllowedOperations), list(p.AllowedResources),
		list(p.DenyOperations), p.MaxRate, p.UpdatedAt)
}

func (s *PostgresStore) DeletePolicy(ctx context.Context, id string) error {
	return s.exec(ctx, ErrInUse, "DELETE FROM policies WHERE workspace_id = $1 AND id = $2", s.workspace.ID, id)
}

// ------------------------------------------------------------------- nodes

const nodeSelect = `SELECT n.id, n.name, n.url, n.deployment, n.token, n.status, n.feed, n.checks,
       n.status_detail, n.last_checked_at, n.created_at, n.updated_at,
       (SELECT count(*) FROM agents a WHERE a.node_id = n.id)
  FROM nodes n WHERE n.workspace_id = $1`

func scanNode(r pgx.Row) (Node, error) {
	var n Node
	err := r.Scan(&n.ID, &n.Name, &n.URL, &n.Deployment, &n.Token, &n.Status, &n.Feed, &n.Checks,
		&n.StatusDetail, &n.LastCheckedAt, &n.CreatedAt, &n.UpdatedAt, &n.AgentCount)
	n.CreatedAt, n.UpdatedAt = n.CreatedAt.UTC(), n.UpdatedAt.UTC()
	if n.LastCheckedAt != nil {
		t := n.LastCheckedAt.UTC()
		n.LastCheckedAt = &t
	}
	return n, err
}

func (s *PostgresStore) Nodes(ctx context.Context) ([]Node, error) {
	rows, err := s.pool.Query(ctx, nodeSelect+" ORDER BY n.created_at, n.id", s.workspace.ID)
	return many(rows, err, scanNode)
}

func (s *PostgresStore) Node(ctx context.Context, id string) (Node, error) {
	rows, err := s.pool.Query(ctx, nodeSelect+" AND n.id = $2", s.workspace.ID, id)
	return one(rows, err, scanNode)
}

func (s *PostgresStore) CreateNode(ctx context.Context, n Node) error {
	return s.exec(ctx, ErrDangling, `INSERT INTO nodes (id, workspace_id, name, url, deployment, token, status, feed,
		checks, status_detail, last_checked_at, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
		n.ID, s.workspace.ID, n.Name, n.URL, n.Deployment, n.Token, n.Status, n.Feed, n.Checks, n.StatusDetail,
		n.LastCheckedAt, n.CreatedAt, n.UpdatedAt)
}

func (s *PostgresStore) UpdateNode(ctx context.Context, n Node) error {
	return s.exec(ctx, ErrDangling, `UPDATE nodes SET name = $3, url = $4, deployment = $5, token = $6, updated_at = $7
		WHERE workspace_id = $1 AND id = $2`, s.workspace.ID, n.ID, n.Name, n.URL, n.Deployment, n.Token, n.UpdatedAt)
}

func (s *PostgresStore) SetNodeStatus(ctx context.Context, id string, st NodeStatus) error {
	return s.exec(ctx, ErrDangling, `UPDATE nodes SET status = $3, feed = $4, checks = $5, status_detail = $6,
		last_checked_at = $7 WHERE workspace_id = $1 AND id = $2`,
		s.workspace.ID, id, st.Status, st.Feed, st.Checks, st.StatusDetail, st.LastCheckedAt)
}

func (s *PostgresStore) DeleteNode(ctx context.Context, id string) error {
	return s.exec(ctx, ErrInUse, "DELETE FROM nodes WHERE workspace_id = $1 AND id = $2", s.workspace.ID, id)
}

// now is the clock for stored timestamps: UTC, at the precision Postgres
// keeps, so a value reads back equal to what was written.
func now() time.Time { return time.Now().UTC().Truncate(time.Microsecond) }
