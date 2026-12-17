package cloud

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
)

// A seed file fills an empty workspace: the reference deployment's projects,
// agents, policies and nodes. Agents name their node and policy by name.
type seedFile struct {
	Policies []PolicyInput `json:"policies"`
	Nodes    []NodeInput   `json:"nodes"`
	Projects []seedProject `json:"projects"`
}

type seedProject struct {
	ProjectInput
	Agents []seedAgent `json:"agents"`
}

type seedAgent struct {
	AgentInput
	Node   string `json:"node"`
	Policy string `json:"policy"`
}

// Seed applies the file at path if the workspace has no projects, policies
// or nodes, and reports whether it did. A workspace somebody has already
// worked in is never touched.
func (s *Server) Seed(ctx context.Context, path string) (bool, error) {
	projects, err := s.store.Projects(ctx)
	if err != nil {
		return false, err
	}
	policies, err := s.store.Policies(ctx)
	if err != nil {
		return false, err
	}
	nodes, err := s.store.Nodes(ctx)
	if err != nil {
		return false, err
	}
	if len(projects)+len(policies)+len(nodes) > 0 {
		return false, nil
	}

	b, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	var seed seedFile
	if err := json.Unmarshal(b, &seed); err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	// The store has no transaction spanning a whole seed, and a half-applied
	// one would never be retried (the workspace is no longer empty). So the
	// file is first applied to a scratch store, where a mistake costs nothing.
	if err := NewServer(NewMemoryStore(), s.opts).applySeed(ctx, seed); err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	if err := s.applySeed(ctx, seed); err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	return true, nil
}

// describe adds what was being created to a validation error, which on its
// own only names fields.
func describe(what, name string, err error) error {
	if ae, ok := err.(*apiError); ok && len(ae.Fields) > 0 {
		return fmt.Errorf("%s %q: %v", what, name, ae.Fields)
	}
	return fmt.Errorf("%s %q: %w", what, name, err)
}

func (s *Server) applySeed(ctx context.Context, seed seedFile) error {
	policyID := map[string]string{}
	for _, in := range seed.Policies {
		p, err := s.createPolicy(ctx, in)
		if err != nil {
			return describe("policy", in.Name, err)
		}
		policyID[p.Name] = p.ID
	}
	nodeID := map[string]string{}
	for _, in := range seed.Nodes {
		// Not probed: at first boot the nodes are usually still starting.
		// Listing nodes checks them.
		n, err := s.createNode(ctx, in, false)
		if err != nil {
			return describe("node", in.Name, err)
		}
		nodeID[n.Name] = n.ID
	}
	// ref resolves a name from the file; an unknown name must not quietly
	// become "no node" or "no policy".
	ref := func(kind, name string, ids map[string]string) (*string, error) {
		if name == "" {
			return nil, nil
		}
		id, ok := ids[name]
		if !ok {
			return nil, fmt.Errorf("names %s %q, which the file does not define", kind, name)
		}
		return &id, nil
	}
	for _, sp := range seed.Projects {
		p, err := s.createProject(ctx, sp.ProjectInput)
		if err != nil {
			return describe("project", sp.Name, err)
		}
		for _, sa := range sp.Agents {
			in := sa.AgentInput
			in.ProjectID = p.ID
			if in.NodeID, err = ref("node", sa.Node, nodeID); err != nil {
				return describe("agent", sa.AgentID, err)
			}
			if in.PolicyID, err = ref("policy", sa.Policy, policyID); err != nil {
				return describe("agent", sa.AgentID, err)
			}
			if _, err := s.createAgent(ctx, in); err != nil {
				return describe("agent", sa.AgentID, err)
			}
		}
	}
	return nil
}
