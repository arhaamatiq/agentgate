package cloud

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"
)

// MemoryStore keeps everything in process memory: for tests and for trying
// the service without a database. Nothing survives a restart.
type MemoryStore struct {
	mu        sync.RWMutex
	workspace Workspace
	projects  map[string]Project
	agents    map[string]Agent
	policies  map[string]Policy
	nodes     map[string]Node

	tenureMeta map[string]agentTenureMeta
	categories map[string][]CategoryConfig          // agentRef -> categories
	quals      map[string]map[string]*Qualification // agentRef|versionKey -> category -> qual
	evidence   map[string][]EvidenceRecord          // agentRef|versionKey -> records
	seenObs    map[string]bool                      // agentRef|versionKey|category|obsID -> true
	approvals  map[string]Approval
	runs       map[string]TaskRun
}

type agentTenureMeta struct {
	alpha    float64
	riskHold float64
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		workspace:  Workspace{ID: newID(), Name: defaultWorkspaceName, Kind: defaultWorkspaceKind},
		projects:   map[string]Project{},
		agents:     map[string]Agent{},
		policies:   map[string]Policy{},
		nodes:      map[string]Node{},
		tenureMeta: map[string]agentTenureMeta{},
		categories: map[string][]CategoryConfig{},
		quals:      map[string]map[string]*Qualification{},
		evidence:   map[string][]EvidenceRecord{},
		seenObs:    map[string]bool{},
		approvals:  map[string]Approval{},
		runs:       map[string]TaskRun{},
	}
}

const (
	defaultWorkspaceName = "Personal"
	defaultWorkspaceKind = "personal"
)

// newID returns a UUIDv7: unique, and sortable by creation time.
func newID() string { return uuid.Must(uuid.NewV7()).String() }

// sorted returns the map's values oldest first (ID order breaks ties, and
// UUIDv7 IDs are themselves time-ordered).
func sorted[T any](m map[string]T, created func(T) time.Time, id func(T) string) []T {
	out := make([]T, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b T) int {
		if c := created(a).Compare(created(b)); c != 0 {
			return c
		}
		if id(a) < id(b) {
			return -1
		}
		return 1
	})
	return out
}

func eq(p *string, id string) bool { return p != nil && *p == id }

func copyPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func (s *MemoryStore) Workspace(context.Context) (Workspace, error) { return s.workspace, nil }
func (s *MemoryStore) Ping(context.Context) error                   { return nil }
func (s *MemoryStore) Close()                                       {}

// count returns how many agents satisfy match. Caller holds mu.
func (s *MemoryStore) count(match func(Agent) bool) int {
	n := 0
	for _, a := range s.agents {
		if match(a) {
			n++
		}
	}
	return n
}

// ---------------------------------------------------------------- projects

func (s *MemoryStore) withProjectCount(p Project) Project {
	p.AgentCount = s.count(func(a Agent) bool { return a.ProjectID == p.ID })
	return p
}

func (s *MemoryStore) Projects(context.Context) ([]Project, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := sorted(s.projects, func(p Project) time.Time { return p.CreatedAt }, func(p Project) string { return p.ID })
	for i := range out {
		out[i] = s.withProjectCount(out[i])
	}
	return out, nil
}

func (s *MemoryStore) Project(_ context.Context, id string) (Project, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.projects[id]
	if !ok {
		return Project{}, ErrNotFound
	}
	return s.withProjectCount(p), nil
}

func (s *MemoryStore) CreateProject(_ context.Context, p Project) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.projects[p.ID] = p
	return nil
}

func (s *MemoryStore) UpdateProject(_ context.Context, p Project) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.projects[p.ID]
	if !ok {
		return ErrNotFound
	}
	cur.Name, cur.Description, cur.UpdatedAt = p.Name, p.Description, p.UpdatedAt
	s.projects[p.ID] = cur
	return nil
}

func (s *MemoryStore) DeleteProject(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.projects[id]; !ok {
		return ErrNotFound
	}
	if s.count(func(a Agent) bool { return a.ProjectID == id }) > 0 {
		return ErrInUse
	}
	delete(s.projects, id)
	return nil
}

// ------------------------------------------------------------------ agents

func cloneAgent(a Agent) Agent {
	a.Deployment, a.NodeID, a.PolicyID = copyPtr(a.Deployment), copyPtr(a.NodeID), copyPtr(a.PolicyID)
	return a
}

func (s *MemoryStore) Agents(_ context.Context, projectID string) ([]Agent, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	all := sorted(s.agents, func(a Agent) time.Time { return a.CreatedAt }, func(a Agent) string { return a.ID })
	out := []Agent{}
	for _, a := range all {
		if projectID == "" || a.ProjectID == projectID {
			out = append(out, cloneAgent(a))
		}
	}
	return out, nil
}

func (s *MemoryStore) Agent(_ context.Context, id string) (Agent, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.agents[id]
	if !ok {
		return Agent{}, ErrNotFound
	}
	return cloneAgent(a), nil
}

// checkAgent applies the constraints the database enforces with keys.
func (s *MemoryStore) checkAgent(a Agent) error {
	for id, other := range s.agents {
		if id != a.ID && other.AgentID == a.AgentID {
			return ErrAgentIDTaken
		}
	}
	if _, ok := s.projects[a.ProjectID]; !ok {
		return ErrDangling
	}
	if a.NodeID != nil {
		if _, ok := s.nodes[*a.NodeID]; !ok {
			return ErrDangling
		}
	}
	if a.PolicyID != nil {
		if _, ok := s.policies[*a.PolicyID]; !ok {
			return ErrDangling
		}
	}
	return nil
}

func (s *MemoryStore) CreateAgent(_ context.Context, a Agent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkAgent(a); err != nil {
		return err
	}
	s.agents[a.ID] = cloneAgent(a)
	return nil
}

func (s *MemoryStore) UpdateAgent(_ context.Context, a Agent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.agents[a.ID]
	if !ok {
		return ErrNotFound
	}
	if err := s.checkAgent(a); err != nil {
		return err
	}
	a = cloneAgent(a)
	a.CreatedAt = cur.CreatedAt
	s.agents[a.ID] = a
	return nil
}

func (s *MemoryStore) DeleteAgent(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.agents[id]; !ok {
		return ErrNotFound
	}
	delete(s.agents, id)
	delete(s.tenureMeta, id)
	delete(s.categories, id)
	prefix := id + "|"
	for k := range s.quals {
		if len(k) >= len(prefix) && k[:len(prefix)] == prefix {
			delete(s.quals, k)
		}
	}
	for k := range s.evidence {
		if len(k) >= len(prefix) && k[:len(prefix)] == prefix {
			delete(s.evidence, k)
		}
	}
	for k := range s.seenObs {
		if len(k) >= len(prefix) && k[:len(prefix)] == prefix {
			delete(s.seenObs, k)
		}
	}
	return nil
}

// ---------------------------------------------------------------- policies

func (s *MemoryStore) policyOut(p Policy) Policy {
	// Own copies, and never nil: the lists are arrays in JSON and in Postgres.
	p.AllowedOperations = list(slices.Clone(p.AllowedOperations))
	p.AllowedResources = list(slices.Clone(p.AllowedResources))
	p.DenyOperations = list(slices.Clone(p.DenyOperations))
	p.AgentCount = s.count(func(a Agent) bool { return eq(a.PolicyID, p.ID) })
	return p
}

func (s *MemoryStore) Policies(context.Context) ([]Policy, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := sorted(s.policies, func(p Policy) time.Time { return p.CreatedAt }, func(p Policy) string { return p.ID })
	for i := range out {
		out[i] = s.policyOut(out[i])
	}
	return out, nil
}

func (s *MemoryStore) Policy(_ context.Context, id string) (Policy, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.policies[id]
	if !ok {
		return Policy{}, ErrNotFound
	}
	return s.policyOut(p), nil
}

func (s *MemoryStore) CreatePolicy(_ context.Context, p Policy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.policies[p.ID] = s.policyOut(p)
	return nil
}

func (s *MemoryStore) UpdatePolicy(_ context.Context, p Policy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.policies[p.ID]
	if !ok {
		return ErrNotFound
	}
	p = s.policyOut(p)
	p.CreatedAt = cur.CreatedAt
	s.policies[p.ID] = p
	return nil
}

func (s *MemoryStore) DeletePolicy(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.policies[id]; !ok {
		return ErrNotFound
	}
	if s.count(func(a Agent) bool { return eq(a.PolicyID, id) }) > 0 {
		return ErrInUse
	}
	delete(s.policies, id)
	return nil
}

// ------------------------------------------------------------------- nodes

func cloneStatus(st NodeStatus) NodeStatus {
	if st.Checks != nil {
		checks := make(map[string]string, len(st.Checks))
		for k, v := range st.Checks {
			checks[k] = v
		}
		st.Checks = checks
	}
	if st.LastCheckedAt != nil {
		t := *st.LastCheckedAt
		st.LastCheckedAt = &t
	}
	return st
}

func (s *MemoryStore) nodeOut(n Node) Node {
	n.NodeStatus = cloneStatus(n.NodeStatus)
	n.AgentCount = s.count(func(a Agent) bool { return eq(a.NodeID, n.ID) })
	return n
}

func (s *MemoryStore) Nodes(context.Context) ([]Node, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := sorted(s.nodes, func(n Node) time.Time { return n.CreatedAt }, func(n Node) string { return n.ID })
	for i := range out {
		out[i] = s.nodeOut(out[i])
	}
	return out, nil
}

func (s *MemoryStore) Node(_ context.Context, id string) (Node, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n, ok := s.nodes[id]
	if !ok {
		return Node{}, ErrNotFound
	}
	return s.nodeOut(n), nil
}

func (s *MemoryStore) CreateNode(_ context.Context, n Node) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n.NodeStatus = cloneStatus(n.NodeStatus)
	s.nodes[n.ID] = n
	return nil
}

func (s *MemoryStore) UpdateNode(_ context.Context, n Node) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.nodes[n.ID]
	if !ok {
		return ErrNotFound
	}
	cur.Name, cur.URL, cur.Deployment, cur.Token, cur.UpdatedAt = n.Name, n.URL, n.Deployment, n.Token, n.UpdatedAt
	s.nodes[n.ID] = cur
	return nil
}

func (s *MemoryStore) SetNodeStatus(_ context.Context, id string, st NodeStatus) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.nodes[id]
	if !ok {
		return ErrNotFound
	}
	cur.NodeStatus = cloneStatus(st)
	s.nodes[id] = cur
	return nil
}

func (s *MemoryStore) DeleteNode(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.nodes[id]; !ok {
		return ErrNotFound
	}
	if s.count(func(a Agent) bool { return eq(a.NodeID, id) }) > 0 {
		return ErrInUse
	}
	delete(s.nodes, id)
	return nil
}
