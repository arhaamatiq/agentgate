package cloud

import (
	"context"
	"errors"
	"os"
	"reflect"
	"testing"
	"time"
)

// eachStore runs test against the memory store and, when
// AGENTGATE_TEST_PG_DSN is set, against PostgreSQL (emptied first). Both
// must behave the same: the handlers are only tested on the memory store.
func eachStore(t *testing.T, test func(t *testing.T, s Store)) {
	t.Run("memory", func(t *testing.T) { test(t, NewMemoryStore()) })
	t.Run("postgres", func(t *testing.T) {
		s := openTestPostgres(t)
		test(t, s)
	})
}

func openTestPostgres(t *testing.T) *PostgresStore {
	t.Helper()
	dsn := os.Getenv("AGENTGATE_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("AGENTGATE_TEST_PG_DSN is not set")
	}
	s, err := OpenPostgres(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	if _, err := s.pool.Exec(context.Background(), "TRUNCATE task_runs, approvals, evidence, qualifications, agent_categories, agents, nodes, policies, projects"); err != nil {
		t.Fatal(err)
	}
	return s
}

var ctx = context.Background()

func is(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got error %v, want %v", err, want)
	}
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// at returns distinct, increasing timestamps at the precision the stores keep.
func at(i int) time.Time { return time.Date(2026, 12, 4, 9, 0, i, 123456000, time.UTC) }

func putProject(t *testing.T, s Store, i int, name string) Project {
	t.Helper()
	p := Project{ID: newID(), Name: name, Description: "about " + name, CreatedAt: at(i), UpdatedAt: at(i)}
	ok(t, s.CreateProject(ctx, p))
	return p
}

func putAgent(t *testing.T, s Store, i int, projectID, agentID string) Agent {
	t.Helper()
	a := Agent{ID: newID(), ProjectID: projectID, Name: agentID, AgentID: agentID, Task: "task",
		Framework: FrameworkOpenAI, Enforcement: EnforcementSDK, CreatedAt: at(i), UpdatedAt: at(i)}
	ok(t, s.CreateAgent(ctx, a))
	return a
}

func TestStoreWorkspace(t *testing.T) {
	eachStore(t, func(t *testing.T, s Store) {
		ws, err := s.Workspace(ctx)
		ok(t, err)
		if ws.ID == "" || ws.Name != "Personal" || ws.Kind != "personal" {
			t.Fatalf("got %+v", ws)
		}
		ok(t, s.Ping(ctx))
	})
}

func TestPostgresKeepsItsWorkspaceAcrossRestarts(t *testing.T) {
	first := openTestPostgres(t)
	again, err := OpenPostgres(ctx, os.Getenv("AGENTGATE_TEST_PG_DSN")) // the schema is applied a second time
	ok(t, err)
	defer again.Close()
	if first.workspace != again.workspace {
		t.Fatalf("workspace changed across opens: %+v then %+v", first.workspace, again.workspace)
	}
}

func TestStoreProjects(t *testing.T) {
	eachStore(t, func(t *testing.T, s Store) {
		b := putProject(t, s, 2, "second")
		a := putProject(t, s, 1, "first")
		putAgent(t, s, 3, a.ID, "one")
		putAgent(t, s, 4, a.ID, "two")

		list, err := s.Projects(ctx)
		ok(t, err)
		a.AgentCount = 2
		if !reflect.DeepEqual(list, []Project{a, b}) {
			t.Fatalf("want oldest first with agent counts and exact timestamps, got %+v", list)
		}
		got, err := s.Project(ctx, a.ID)
		ok(t, err)
		if !reflect.DeepEqual(got, a) {
			t.Fatalf("got %+v, want %+v", got, a)
		}

		b.Name, b.Description, b.UpdatedAt = "renamed", "", at(9)
		ok(t, s.UpdateProject(ctx, b))
		got, _ = s.Project(ctx, b.ID)
		if !reflect.DeepEqual(got, b) {
			t.Fatalf("after update got %+v, want %+v", got, b)
		}

		_, err = s.Project(ctx, "missing")
		is(t, err, ErrNotFound)
		is(t, s.UpdateProject(ctx, Project{ID: "missing", Name: "x", UpdatedAt: at(1)}), ErrNotFound)
		is(t, s.DeleteProject(ctx, "missing"), ErrNotFound)
		is(t, s.DeleteProject(ctx, a.ID), ErrInUse)
		ok(t, s.DeleteProject(ctx, b.ID))
		if list, _ = s.Projects(ctx); len(list) != 1 {
			t.Fatalf("%d projects left, want 1", len(list))
		}
	})
}

func TestStoreAgents(t *testing.T) {
	eachStore(t, func(t *testing.T, s Store) {
		p1, p2 := putProject(t, s, 1, "p1"), putProject(t, s, 2, "p2")
		node := Node{ID: newID(), Name: "n", URL: "http://n", Deployment: DeploymentLocal,
			NodeStatus: NodeStatus{Status: StatusUnknown, Feed: FeedUnknown}, CreatedAt: at(1), UpdatedAt: at(1)}
		ok(t, s.CreateNode(ctx, node))
		policy := Policy{ID: newID(), Name: "pol", CreatedAt: at(1), UpdatedAt: at(1)}
		ok(t, s.CreatePolicy(ctx, policy))

		plain := putAgent(t, s, 3, p1.ID, "plain")
		full := Agent{ID: newID(), ProjectID: p2.ID, Name: "Full", AgentID: "full", Task: "do things",
			Framework: FrameworkMCP, Enforcement: EnforcementGateway, Deployment: ptr(DeploymentAzure),
			NodeID: &node.ID, PolicyID: &policy.ID, CreatedAt: at(4), UpdatedAt: at(4)}
		ok(t, s.CreateAgent(ctx, full))

		all, err := s.Agents(ctx, "")
		ok(t, err)
		if !reflect.DeepEqual(all, []Agent{plain, full}) {
			t.Fatalf("got %+v", all)
		}
		if one, _ := s.Agents(ctx, p2.ID); !reflect.DeepEqual(one, []Agent{full}) {
			t.Fatalf("project filter: got %+v", one)
		}
		if none, _ := s.Agents(ctx, "missing"); none == nil || len(none) != 0 {
			t.Fatalf("want an empty, non-nil list, got %#v", none)
		}

		// agent_id is unique in the workspace, on create and on update.
		dup := plain
		dup.ID = newID()
		is(t, s.CreateAgent(ctx, dup), ErrAgentIDTaken)
		clash := full
		clash.AgentID = "plain"
		is(t, s.UpdateAgent(ctx, clash), ErrAgentIDTaken)

		// An agent cannot point at records that do not exist.
		for _, breakIt := range []func(*Agent){
			func(a *Agent) { a.ProjectID = "missing" },
			func(a *Agent) { a.NodeID = ptr("missing") },
			func(a *Agent) { a.PolicyID = ptr("missing") },
		} {
			bad := Agent{ID: newID(), ProjectID: p1.ID, Name: "bad", AgentID: "bad-" + newID()[24:],
				Framework: FrameworkOpenAI, Enforcement: EnforcementSDK, CreatedAt: at(5), UpdatedAt: at(5)}
			breakIt(&bad)
			is(t, s.CreateAgent(ctx, bad), ErrDangling)
			broken := full
			breakIt(&broken)
			is(t, s.UpdateAgent(ctx, broken), ErrDangling)
		}

		// Update replaces everything editable, including clearing the optional fields.
		full.ProjectID, full.Name, full.AgentID, full.Task = p1.ID, "Renamed", "renamed", ""
		full.Framework, full.Enforcement, full.Deployment, full.NodeID, full.PolicyID = FrameworkLangChain, EnforcementSDK, nil, nil, nil
		full.UpdatedAt = at(8)
		ok(t, s.UpdateAgent(ctx, full))
		got, err := s.Agent(ctx, full.ID)
		ok(t, err)
		if !reflect.DeepEqual(got, full) {
			t.Fatalf("after update got %+v, want %+v", got, full)
		}

		is(t, s.UpdateAgent(ctx, Agent{ID: "missing", ProjectID: p1.ID, AgentID: "zz", UpdatedAt: at(1)}), ErrNotFound)
		is(t, s.DeleteAgent(ctx, "missing"), ErrNotFound)
		ok(t, s.DeleteAgent(ctx, plain.ID))
		_, err = s.Agent(ctx, plain.ID)
		is(t, err, ErrNotFound)
	})
}

func TestStorePolicies(t *testing.T) {
	eachStore(t, func(t *testing.T, s Store) {
		empty := Policy{ID: newID(), Name: "empty", CreatedAt: at(1), UpdatedAt: at(1)}
		ok(t, s.CreatePolicy(ctx, empty))
		full := Policy{ID: newID(), Name: "full", Description: "d", AllowedOperations: []string{"read", "send"},
			AllowedResources: []string{"sales", "/srv/reports", "it's, \"quoted\""}, DenyOperations: []string{"delete"},
			MaxRate: 60, CreatedAt: at(2), UpdatedAt: at(2)}
		ok(t, s.CreatePolicy(ctx, full))

		p := putProject(t, s, 1, "p")
		a := putAgent(t, s, 3, p.ID, "a")
		a.PolicyID = &full.ID
		ok(t, s.UpdateAgent(ctx, a))

		list, err := s.Policies(ctx)
		ok(t, err)
		// Lists come back as empty arrays, never null.
		empty.AllowedOperations, empty.AllowedResources, empty.DenyOperations = []string{}, []string{}, []string{}
		full.AgentCount = 1
		if !reflect.DeepEqual(list, []Policy{empty, full}) {
			t.Fatalf("got %+v", list)
		}

		full.Name, full.AllowedOperations, full.DenyOperations, full.MaxRate, full.UpdatedAt = "edited", []string{"read"}, []string{}, 0, at(7)
		ok(t, s.UpdatePolicy(ctx, full))
		got, err := s.Policy(ctx, full.ID)
		ok(t, err)
		if !reflect.DeepEqual(got, full) {
			t.Fatalf("after update got %+v, want %+v", got, full)
		}

		is(t, s.DeletePolicy(ctx, full.ID), ErrInUse)
		ok(t, s.DeleteAgent(ctx, a.ID))
		ok(t, s.DeletePolicy(ctx, full.ID))
		is(t, s.DeletePolicy(ctx, full.ID), ErrNotFound)
		is(t, s.UpdatePolicy(ctx, full), ErrNotFound)
		_, err = s.Policy(ctx, full.ID)
		is(t, err, ErrNotFound)
	})
}

func TestStoreNodes(t *testing.T) {
	eachStore(t, func(t *testing.T, s Store) {
		n := Node{ID: newID(), Name: "edge", URL: "http://edge:8080", Deployment: DeploymentAzure, Token: "s3cret",
			NodeStatus: NodeStatus{Status: StatusUnknown, Feed: FeedUnknown}, CreatedAt: at(1), UpdatedAt: at(1)}
		ok(t, s.CreateNode(ctx, n))
		got, err := s.Node(ctx, n.ID)
		ok(t, err)
		if !reflect.DeepEqual(got, n) {
			t.Fatalf("got %+v, want %+v", got, n)
		}

		checked := at(5)
		st := NodeStatus{Status: StatusDegraded, Feed: FeedEnabled, StatusDetail: "state: down",
			Checks: map[string]string{"judge": "ok", "state": "down", "audit": "ok"}, LastCheckedAt: &checked}
		ok(t, s.SetNodeStatus(ctx, n.ID, st))
		is(t, s.SetNodeStatus(ctx, "missing", st), ErrNotFound)

		// Editing a node keeps what the last probe found.
		n.Name, n.URL, n.Deployment, n.Token, n.UpdatedAt = "edge-2", "https://edge", DeploymentSelfHosted, "", at(6)
		ok(t, s.UpdateNode(ctx, n))
		n.NodeStatus = st
		got, _ = s.Node(ctx, n.ID)
		if !reflect.DeepEqual(got, n) {
			t.Fatalf("after update got %+v, want %+v", got, n)
		}

		p := putProject(t, s, 1, "p")
		a := putAgent(t, s, 2, p.ID, "a")
		a.NodeID = &n.ID
		ok(t, s.UpdateAgent(ctx, a))
		list, err := s.Nodes(ctx)
		ok(t, err)
		if len(list) != 1 || list[0].AgentCount != 1 {
			t.Fatalf("got %+v", list)
		}
		is(t, s.DeleteNode(ctx, n.ID), ErrInUse)
		ok(t, s.DeleteAgent(ctx, a.ID))
		ok(t, s.DeleteNode(ctx, n.ID))
		is(t, s.DeleteNode(ctx, n.ID), ErrNotFound)
		is(t, s.UpdateNode(ctx, n), ErrNotFound)
	})
}
