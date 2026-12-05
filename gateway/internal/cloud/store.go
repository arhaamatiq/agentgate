package cloud

import (
	"context"
	"errors"
)

var (
	ErrNotFound = errors.New("not found")
	// ErrInUse: the record cannot be deleted while agents refer to it.
	ErrInUse = errors.New("still in use")
	// ErrAgentIDTaken: agent_id is unique within a workspace.
	ErrAgentIDTaken = errors.New("agent_id already in use")
	// ErrDangling: an agent names a project, node or policy that does not exist.
	ErrDangling = errors.New("referenced record does not exist")
)

// Store persists the default workspace's records. Lists are ordered oldest
// first. Reads fill in the derived AgentCount fields; writes ignore them.
// Updates replace the user-editable columns and updated_at only.
type Store interface {
	Workspace(ctx context.Context) (Workspace, error)

	Projects(ctx context.Context) ([]Project, error)
	Project(ctx context.Context, id string) (Project, error)
	CreateProject(ctx context.Context, p Project) error
	UpdateProject(ctx context.Context, p Project) error
	DeleteProject(ctx context.Context, id string) error // ErrInUse while it has agents

	// Agents lists every agent, or one project's when projectID is not empty.
	Agents(ctx context.Context, projectID string) ([]Agent, error)
	Agent(ctx context.Context, id string) (Agent, error)
	CreateAgent(ctx context.Context, a Agent) error // ErrAgentIDTaken, ErrDangling
	UpdateAgent(ctx context.Context, a Agent) error // ErrAgentIDTaken, ErrDangling
	DeleteAgent(ctx context.Context, id string) error

	Policies(ctx context.Context) ([]Policy, error)
	Policy(ctx context.Context, id string) (Policy, error)
	CreatePolicy(ctx context.Context, p Policy) error
	UpdatePolicy(ctx context.Context, p Policy) error
	DeletePolicy(ctx context.Context, id string) error // ErrInUse while assigned

	Nodes(ctx context.Context) ([]Node, error)
	Node(ctx context.Context, id string) (Node, error)
	CreateNode(ctx context.Context, n Node) error
	UpdateNode(ctx context.Context, n Node) error // name, url, deployment, token
	SetNodeStatus(ctx context.Context, id string, st NodeStatus) error
	DeleteNode(ctx context.Context, id string) error // ErrInUse while assigned

	Ping(ctx context.Context) error
	Close()
}
