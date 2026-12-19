package cloud

import (
	"context"
	"errors"
	"net/http"
)

// The create* methods hold the rules for a new record. The HTTP handlers and
// the seed loader both go through them.

// ---------------------------------------------------------------- projects

func (s *Server) createProject(ctx context.Context, in ProjectInput) (Project, error) {
	if err := invalid(in.normalize()); err != nil {
		return Project{}, err
	}
	t := now()
	p := Project{ID: newID(), Name: in.Name, Description: in.Description, CreatedAt: t, UpdatedAt: t}
	return p, s.store.CreateProject(ctx, p)
}

func (s *Server) listProjects(r *http.Request) (int, any, error) {
	projects, err := s.store.Projects(r.Context())
	return http.StatusOK, map[string]any{"projects": projects}, err
}

func (s *Server) postProject(r *http.Request) (int, any, error) {
	var in ProjectInput
	if err := decode(r, &in); err != nil {
		return 0, nil, err
	}
	p, err := s.createProject(r.Context(), in)
	return http.StatusCreated, p, err
}

func (s *Server) getProject(r *http.Request) (int, any, error) {
	p, err := s.store.Project(r.Context(), r.PathValue("id"))
	return http.StatusOK, p, named(err, "project")
}

func (s *Server) patchProject(r *http.Request) (int, any, error) {
	ctx := r.Context()
	p, err := s.store.Project(ctx, r.PathValue("id"))
	if err != nil {
		return 0, nil, named(err, "project")
	}
	in, err := patch(r, p.input())
	if err != nil {
		return 0, nil, err
	}
	if err := invalid(in.normalize()); err != nil {
		return 0, nil, err
	}
	p.Name, p.Description, p.UpdatedAt = in.Name, in.Description, now()
	return http.StatusOK, p, named(s.store.UpdateProject(ctx, p), "project")
}

func (s *Server) deleteProject(r *http.Request) (int, any, error) {
	err := s.store.DeleteProject(r.Context(), r.PathValue("id"))
	if errors.Is(err, ErrInUse) {
		err = conflict("This project still has agents. Delete or move them first.")
	}
	return http.StatusNoContent, nil, named(err, "project")
}

// named turns the store's ErrNotFound into a 404 that says what is missing.
func named(err error, what string) error {
	if errors.Is(err, ErrNotFound) {
		return notFound(what)
	}
	return err
}

// ------------------------------------------------------------------ agents

// agentRefs loads the node and policy an agent input names. A project, node
// or policy that does not exist is a field error.
func (s *Server) agentRefs(ctx context.Context, in AgentInput, needProject bool) (*Node, *Policy, error) {
	f := fieldErrors{}
	found := func(field string, err error) (bool, error) {
		if errors.Is(err, ErrNotFound) {
			f.add(field, "does not exist")
			return false, nil
		}
		return err == nil, err
	}
	switch {
	case in.ProjectID != "":
		_, err := s.store.Project(ctx, in.ProjectID)
		if _, err := found("project_id", err); err != nil {
			return nil, nil, err
		}
	case needProject:
		f.add("project_id", "is required")
	}
	var node *Node
	if in.NodeID != nil {
		n, err := s.store.Node(ctx, *in.NodeID)
		if ok, err := found("node_id", err); err != nil {
			return nil, nil, err
		} else if ok {
			node = &n
		}
	}
	var policy *Policy
	if in.PolicyID != nil {
		p, err := s.store.Policy(ctx, *in.PolicyID)
		if ok, err := found("policy_id", err); err != nil {
			return nil, nil, err
		} else if ok {
			policy = &p
		}
	}
	return node, policy, invalid(f)
}

// checkAgent validates an input for storing.
func (s *Server) checkAgent(ctx context.Context, in *AgentInput) error {
	if err := invalid(in.normalize(s.registry)); err != nil {
		return err
	}
	_, _, err := s.agentRefs(ctx, *in, true)
	return err
}

func (a *Agent) apply(in AgentInput) {
	a.ProjectID, a.Name, a.AgentID, a.Task = in.ProjectID, in.Name, in.AgentID, in.Task
	a.Framework, a.Enforcement, a.Deployment, a.NodeID, a.PolicyID = in.Framework, in.Enforcement, in.Deployment, in.NodeID, in.PolicyID
	a.Model, a.PromptSHA, a.ToolsSHA = in.Model, in.PromptSHA, in.ToolsSHA
}

func (s *Server) createAgent(ctx context.Context, in AgentInput) (Agent, error) {
	if err := s.checkAgent(ctx, &in); err != nil {
		return Agent{}, err
	}
	t := now()
	a := Agent{ID: newID(), CreatedAt: t, UpdatedAt: t}
	a.apply(in)
	return a, s.store.CreateAgent(ctx, a)
}

func (s *Server) listAgents(r *http.Request) (int, any, error) {
	agents, err := s.store.Agents(r.Context(), r.URL.Query().Get("project_id"))
	return http.StatusOK, map[string]any{"agents": agents}, err
}

func (s *Server) postAgent(r *http.Request) (int, any, error) {
	var in AgentInput
	if err := decode(r, &in); err != nil {
		return 0, nil, err
	}
	a, err := s.createAgent(r.Context(), in)
	return http.StatusCreated, a, err
}

func (s *Server) getAgent(r *http.Request) (int, any, error) {
	a, err := s.store.Agent(r.Context(), r.PathValue("id"))
	return http.StatusOK, a, named(err, "agent")
}

func (s *Server) patchAgent(r *http.Request) (int, any, error) {
	ctx := r.Context()
	a, err := s.store.Agent(ctx, r.PathValue("id"))
	if err != nil {
		return 0, nil, named(err, "agent")
	}
	in, err := patch(r, a.input())
	if err != nil {
		return 0, nil, err
	}
	if err := s.checkAgent(ctx, &in); err != nil {
		return 0, nil, err
	}
	a.apply(in)
	a.UpdatedAt = now()
	return http.StatusOK, a, named(s.store.UpdateAgent(ctx, a), "agent")
}

func (s *Server) deleteAgent(r *http.Request) (int, any, error) {
	return http.StatusNoContent, nil, named(s.store.DeleteAgent(r.Context(), r.PathValue("id")), "agent")
}

func (s *Server) getAgentSetup(r *http.Request) (int, any, error) {
	ctx := r.Context()
	a, err := s.store.Agent(ctx, r.PathValue("id"))
	if err != nil {
		return 0, nil, named(err, "agent")
	}
	node, policy, err := s.agentRefs(ctx, a.input(), false)
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, s.buildSetup(a.input(), node, policy), nil
}

// previewSetup shows the setup for an agent that is not stored yet, so the
// name and project may still be missing.
func (s *Server) previewSetup(r *http.Request) (int, any, error) {
	var in AgentInput
	if err := decode(r, &in); err != nil {
		return 0, nil, err
	}
	f := in.normalize(s.registry)
	delete(f, "name")
	if err := invalid(f); err != nil {
		return 0, nil, err
	}
	node, policy, err := s.agentRefs(r.Context(), in, false)
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, s.buildSetup(in, node, policy), nil
}

// ---------------------------------------------------------------- policies

func (p *Policy) apply(in PolicyInput) {
	p.Name, p.Description, p.MaxRate = in.Name, in.Description, in.MaxRate
	p.AllowedOperations, p.AllowedResources, p.DenyOperations = in.AllowedOperations, in.AllowedResources, in.DenyOperations
}

func (s *Server) createPolicy(ctx context.Context, in PolicyInput) (Policy, error) {
	if err := invalid(in.normalize()); err != nil {
		return Policy{}, err
	}
	t := now()
	p := Policy{ID: newID(), CreatedAt: t, UpdatedAt: t}
	p.apply(in)
	return p, s.store.CreatePolicy(ctx, p)
}

func (s *Server) listPolicies(r *http.Request) (int, any, error) {
	policies, err := s.store.Policies(r.Context())
	return http.StatusOK, map[string]any{"policies": policies}, err
}

func (s *Server) postPolicy(r *http.Request) (int, any, error) {
	var in PolicyInput
	if err := decode(r, &in); err != nil {
		return 0, nil, err
	}
	p, err := s.createPolicy(r.Context(), in)
	return http.StatusCreated, p, err
}

func (s *Server) getPolicy(r *http.Request) (int, any, error) {
	p, err := s.store.Policy(r.Context(), r.PathValue("id"))
	return http.StatusOK, p, named(err, "policy")
}

func (s *Server) patchPolicy(r *http.Request) (int, any, error) {
	ctx := r.Context()
	p, err := s.store.Policy(ctx, r.PathValue("id"))
	if err != nil {
		return 0, nil, named(err, "policy")
	}
	in, err := patch(r, p.input())
	if err != nil {
		return 0, nil, err
	}
	if err := invalid(in.normalize()); err != nil {
		return 0, nil, err
	}
	p.apply(in)
	p.UpdatedAt = now()
	return http.StatusOK, p, named(s.store.UpdatePolicy(ctx, p), "policy")
}

func (s *Server) deletePolicy(r *http.Request) (int, any, error) {
	err := s.store.DeletePolicy(r.Context(), r.PathValue("id"))
	if errors.Is(err, ErrInUse) {
		err = conflict("This policy is assigned to agents. Unassign it first.")
	}
	return http.StatusNoContent, nil, named(err, "policy")
}

func (s *Server) getPolicyYAML(r *http.Request) (int, any, error) {
	p, err := s.store.Policy(r.Context(), r.PathValue("id"))
	if err != nil {
		return 0, nil, named(err, "policy")
	}
	return http.StatusOK, policyFile(p), nil
}

// ------------------------------------------------------------------- nodes

// createNode registers a node. With probe it is checked right away;
// without, its status is unknown until nodes are next listed.
func (s *Server) createNode(ctx context.Context, in NodeInput, probe bool) (Node, error) {
	if err := invalid(in.normalize(s.registry)); err != nil {
		return Node{}, err
	}
	t := now()
	n := Node{ID: newID(), Name: in.Name, URL: in.URL, Deployment: in.Deployment, CreatedAt: t, UpdatedAt: t}
	n.NodeStatus = NodeStatus{Status: StatusUnknown, Feed: FeedUnknown}
	if in.Token != nil {
		n.Token = *in.Token
	}
	if probe {
		n.NodeStatus = s.probe(ctx, n)
	}
	return n, s.store.CreateNode(ctx, n)
}

func (s *Server) listNodes(r *http.Request) (int, any, error) {
	ctx := r.Context()
	nodes, err := s.store.Nodes(ctx)
	if err != nil {
		return 0, nil, err
	}
	s.refresh(ctx, nodes)
	return http.StatusOK, map[string]any{"nodes": nodes}, nil
}

func (s *Server) postNode(r *http.Request) (int, any, error) {
	var in NodeInput
	if err := decode(r, &in); err != nil {
		return 0, nil, err
	}
	n, err := s.createNode(r.Context(), in, true)
	return http.StatusCreated, n, err
}

func (s *Server) getNode(r *http.Request) (int, any, error) {
	n, err := s.store.Node(r.Context(), r.PathValue("id"))
	return http.StatusOK, n, named(err, "node")
}

func (s *Server) patchNode(r *http.Request) (int, any, error) {
	ctx := r.Context()
	n, err := s.store.Node(ctx, r.PathValue("id"))
	if err != nil {
		return 0, nil, named(err, "node")
	}
	in, err := patch(r, n.input())
	if err != nil {
		return 0, nil, err
	}
	if err := invalid(in.normalize(s.registry)); err != nil {
		return 0, nil, err
	}
	n.Name, n.URL, n.Deployment, n.UpdatedAt = in.Name, in.URL, in.Deployment, now()
	if in.Token != nil {
		n.Token = *in.Token
	}
	if err := s.store.UpdateNode(ctx, n); err != nil {
		return 0, nil, named(err, "node")
	}
	// The URL or token may have changed what the node answers.
	return s.reprobe(ctx, n)
}

func (s *Server) checkNode(r *http.Request) (int, any, error) {
	ctx := r.Context()
	n, err := s.store.Node(ctx, r.PathValue("id"))
	if err != nil {
		return 0, nil, named(err, "node")
	}
	return s.reprobe(ctx, n)
}

func (s *Server) reprobe(ctx context.Context, n Node) (int, any, error) {
	n.NodeStatus = s.probe(ctx, n)
	return http.StatusOK, n, named(s.store.SetNodeStatus(ctx, n.ID, n.NodeStatus), "node")
}

func (s *Server) deleteNode(r *http.Request) (int, any, error) {
	err := s.store.DeleteNode(r.Context(), r.PathValue("id"))
	if errors.Is(err, ErrInUse) {
		err = conflict("Agents are assigned to this node. Reassign them first.")
	}
	return http.StatusNoContent, nil, named(err, "node")
}

func (s *Server) getNodePolicy(r *http.Request) (int, any, error) {
	ctx := r.Context()
	n, err := s.store.Node(ctx, r.PathValue("id"))
	if err != nil {
		return 0, nil, named(err, "node")
	}
	agents, err := s.store.Agents(ctx, "")
	if err != nil {
		return 0, nil, err
	}
	policies, err := s.store.Policies(ctx)
	if err != nil {
		return 0, nil, err
	}
	byID := map[string]Policy{}
	for _, p := range policies {
		byID[p.ID] = p
	}
	tenureBlocks := map[string]*tenurePolicyBlock{}
	for _, a := range agents {
		if !eq(a.NodeID, n.ID) || a.PolicyID == nil {
			continue
		}
		p := byID[*a.PolicyID]
		if blk := s.buildTenureEntry(ctx, a, &p); blk != nil {
			tenureBlocks[a.ID] = blk
		}
	}
	return http.StatusOK, nodePolicyFileWithTenure(n, agents, policies, tenureBlocks), nil
}
