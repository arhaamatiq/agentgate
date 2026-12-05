package cloud

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/arhaamatiq/agentgate/gateway/internal/gateway"
	"github.com/arhaamatiq/agentgate/gateway/internal/rules"
)

// loadPolicy loads generated YAML the way a gateway would.
func loadPolicy(t *testing.T, content string) *gateway.Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.yaml")
	ok(t, os.WriteFile(path, []byte(content), 0o644))
	cfg, err := gateway.LoadConfig(path)
	if err != nil {
		t.Fatalf("the gateway rejects the generated file: %v\n%s", err, content)
	}
	return cfg
}

func files(s Setup) map[string]File {
	out := map[string]File{}
	for _, f := range s.Files {
		out[f.Path] = f
	}
	return out
}

func has(t *testing.T, where, text string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(text, w) {
			t.Errorf("%s: missing %q in:\n%s", where, w, text)
		}
	}
}

// awkward values are legal in a policy but meaningful to YAML: a generator
// that pasted strings together would produce a broken or different file.
var awkward = PolicyInput{
	Name:              `Support: "tier 1" # reviewed`,
	AllowedOperations: []string{"read", "send", "restart_service"},
	AllowedResources: []string{"tickets", "support@company.com", "/srv/reports: q3", "#data-team", "- leading dash",
		"it's", `say "hi"`, "[bracket]", "{brace}", "yes", "null", "007", "https://api.example.com/v1?x=1&y=2", "café", "a, b"},
	DenyOperations: []string{"delete", "*"},
	MaxRate:        120,
}

func TestNodePolicyLoadsInTheGateway(t *testing.T) {
	a, _ := newAPI(t, Options{})
	proj := a.project("Research")
	node := a.node("edge: primary # 1", "http://127.0.0.1:1")
	other := a.node("other", "http://127.0.0.1:2")
	pol := a.policy(awkward)
	readOnly := a.policy(PolicyInput{Name: "read only", AllowedOperations: []string{"read"}})

	assign := func(agentID, task string, nodeID, policyID *string) {
		in := gatewayAgent(proj.ID, agentID)
		in.Task, in.NodeID, in.PolicyID = task, nodeID, policyID
		a.agent(in)
	}
	assign("support-agent", `Answer: tickets #1 to #9, "politely" - yes`, &node.ID, &pol.ID)
	assign("reporting-agent", "", &node.ID, &readOnly.ID)
	assign("unassigned-agent", "No policy yet.", &node.ID, nil)
	assign("elsewhere-agent", "On another node.", &other.ID, &pol.ID)

	var f File
	a.call("GET", "/api/v1/nodes/"+node.ID+"/policy", nil, 200, &f)
	if f.Path != "policy.yaml" || f.Language != "yaml" || !strings.Contains(f.Description, "2 of its 3 agents") {
		t.Fatalf("got %+v", f)
	}
	// The agent without a policy is named, so its absence is not a surprise.
	has(t, "header", f.Content, `"edge: primary # 1"`, "unassigned-agent", "agentgate-gateway serve --config policy.yaml")

	t.Setenv("AGENTGATE_FEED_TOKEN", "feed-secret")
	t.Setenv("AGENTGATE_MCP_UPSTREAM", "http://mcp-server:9000/mcp")
	cfg := loadPolicy(t, f.Content)

	want := map[string]gateway.AgentPolicy{
		"support-agent": {Scope: rules.Scope{Task: `Answer: tickets #1 to #9, "politely" - yes`,
			AllowedOperations: awkward.AllowedOperations, AllowedResources: awkward.AllowedResources,
			DenyOperations: awkward.DenyOperations, MaxRate: 120}},
		"reporting-agent": {Scope: rules.Scope{AllowedOperations: []string{"read"}, AllowedResources: []string{}}},
	}
	if !reflect.DeepEqual(cfg.Agents, want) {
		t.Fatalf("the gateway loaded\n%+v\nwant\n%+v\nfrom\n%s", cfg.Agents, want, f.Content)
	}
	// A node configured from this file has its feed on, with the token and
	// MCP upstream taken from its own environment.
	if !cfg.Feed.Enabled || cfg.Feed.Token != "feed-secret" || cfg.MCP.Upstreams["default"] != "http://mcp-server:9000/mcp" {
		t.Fatalf("feed %+v, upstreams %v", cfg.Feed, cfg.MCP.Upstreams)
	}

	// Without those variables: an open feed and no upstream, not a broken file.
	t.Setenv("AGENTGATE_FEED_TOKEN", "")
	t.Setenv("AGENTGATE_MCP_UPSTREAM", "")
	if cfg := loadPolicy(t, f.Content); !cfg.Feed.Enabled || cfg.Feed.Token != "" || cfg.MCP.Upstreams["default"] != "" {
		t.Fatalf("feed %+v, upstreams %v", cfg.Feed, cfg.MCP.Upstreams)
	}

	// A node with no agents still gets a loadable file.
	empty := a.node("empty", "http://127.0.0.1:3")
	a.call("GET", "/api/v1/nodes/"+empty.ID+"/policy", nil, 200, &f)
	if cfg := loadPolicy(t, f.Content); len(cfg.Agents) != 0 || !cfg.Feed.Enabled {
		t.Fatalf("got %+v", cfg.Agents)
	}
}

func TestPolicyYAMLLoadsInTheGateway(t *testing.T) {
	a, _ := newAPI(t, Options{})
	pol := a.policy(awkward)
	var f File
	a.call("GET", "/api/v1/policies/"+pol.ID+"/yaml", nil, 200, &f)
	cfg := loadPolicy(t, f.Content)
	got, found := cfg.Agents["<agent-id>"]
	if !found || len(cfg.Agents) != 1 {
		t.Fatalf("want one placeholder agent, got %+v from\n%s", cfg.Agents, f.Content)
	}
	if !reflect.DeepEqual(got.Scope, rules.Scope{AllowedOperations: awkward.AllowedOperations,
		AllowedResources: awkward.AllowedResources, DenyOperations: awkward.DenyOperations, MaxRate: 120}) {
		t.Fatalf("got %+v", got.Scope)
	}
	// It is a fragment for an existing file: it must not switch anything on.
	if cfg.Feed.Enabled || strings.Contains(f.Content, "feed:") || strings.Contains(f.Content, "mcp:") {
		t.Fatalf("a policy fragment changed gateway settings:\n%s", f.Content)
	}
}

func TestSetupForEachCombination(t *testing.T) {
	a, _ := newAPI(t, Options{})
	proj := a.project("Research")
	node := a.node("local-gateway", "http://127.0.0.1:1")
	pol := a.policy(PolicyInput{Name: "Reporting", AllowedOperations: []string{"read"},
		AllowedResources: []string{"sales", `q"3`}, DenyOperations: []string{"delete"}, MaxRate: 60})
	const task = `Summarize "Q4" revenue.`

	setup := func(agentID, framework, enforcement string, deployment, nodeID, policyID *string) Setup {
		t.Helper()
		in := AgentInput{ProjectID: proj.ID, Name: agentID, AgentID: agentID, Task: task, Framework: framework,
			Enforcement: enforcement, Deployment: deployment, NodeID: nodeID, PolicyID: policyID}
		// The preview and the stored agent's setup are the same document.
		var preview, stored Setup
		a.call("POST", "/api/v1/agents/setup-preview", in, 200, &preview)
		a.call("GET", "/api/v1/agents/"+a.agent(in).ID+"/setup", nil, 200, &stored)
		if !reflect.DeepEqual(preview, stored) {
			t.Fatalf("%s: preview and stored setup differ:\n%+v\n%+v", agentID, preview, stored)
		}
		if len(stored.Steps) == 0 {
			t.Fatalf("%s: no steps", agentID)
		}
		for _, s := range stored.Steps {
			if s.Title == "" || s.Detail == "" {
				t.Errorf("%s: empty step %+v", agentID, s)
			}
		}
		for _, f := range stored.Files {
			if f.Path == "" || f.Description == "" || f.Content == "" || !strings.HasSuffix(f.Content, "\n") ||
				!contains([]string{"yaml", "python", "bash", "json", "text"}, f.Language) {
				t.Errorf("%s: malformed file %+v", agentID, f)
			}
		}
		return stored
	}
	local := ptr(DeploymentLocal)

	t.Run("Microsoft Agent Framework on the gateway", func(t *testing.T) {
		s := setup("af-agent", FrameworkAgentFramework, EnforcementGateway, local, &node.ID, &pol.ID)
		if s.Summary != "Microsoft Agent Framework · Go Gateway · Local machine" {
			t.Errorf("summary %q", s.Summary)
		}
		f := files(s)
		has(t, "requirements.txt", f["requirements.txt"].Content,
			"agentgate-acs[agent-framework] @ git+https://github.com/arhaamatiq/agentgate#subdirectory=integrations/acs")
		has(t, "agent.py", f["agent.py"].Content, "from agent_framework import Agent",
			"from agentgate_acs import agentgate_middleware", `name="af-agent"`,
			`middleware=[agentgate_middleware(gateway_url="http://127.0.0.1:1", agent_id="af-agent")]`)
		// The policy entry is exactly what the gateway needs for this agent.
		cfg := loadPolicy(t, f["policy.yaml"].Content)
		want := rules.Scope{Task: task, AllowedOperations: []string{"read"}, AllowedResources: []string{"sales", `q"3`},
			DenyOperations: []string{"delete"}, MaxRate: 60}
		if len(cfg.Agents) != 1 || !reflect.DeepEqual(cfg.Agents["af-agent"].Scope, want) || cfg.Feed.Enabled {
			t.Errorf("policy entry loaded as %+v", cfg.Agents)
		}
	})

	t.Run("no node and no policy yet", func(t *testing.T) {
		s := setup("bare-agent", FrameworkAgentFramework, EnforcementGateway, ptr(DeploymentAzure), nil, nil)
		f := files(s)
		if _, found := f["policy.yaml"]; found {
			t.Error("a policy file was generated for an agent with no policy")
		}
		has(t, "agent.py", f["agent.py"].Content, `gateway_url="https://<your-gateway-host>"`)
		steps, _ := json.Marshal(s.Steps)
		has(t, "steps", string(steps), "Assign a policy", "deploy/azure", "blocks every call")
		if s.Summary != "Microsoft Agent Framework · Go Gateway · Microsoft Azure" {
			t.Errorf("summary %q", s.Summary)
		}
	})

	for _, c := range []struct{ framework, extras, patched string }{
		{FrameworkOpenAI, "agentgate-py[gateway]", "the OpenAI SDK"},
		{FrameworkLangChain, "agentgate-py[gateway,langchain]", "LangChain's BaseTool"},
	} {
		t.Run(c.framework+" on the gateway", func(t *testing.T) {
			f := files(setup(c.framework+"-gw", c.framework, EnforcementGateway, local, nil, &pol.ID))
			has(t, "requirements.txt", f["requirements.txt"].Content, c.extras+" @ git+https://github.com/arhaamatiq/agentgate\n")
			has(t, "agent.py", f["agent.py"].Content, c.patched, `agentgate.protect_all(gateway_url="http://localhost:8080")`,
				`agentgate.agent_context(agent_id="`+c.framework+`-gw", task_description="Summarize \"Q4\" revenue.")`,
				"agentgate.FirewallBlockedError")
			if _, found := f["policy.yaml"]; !found {
				t.Error("no policy entry for the gateway")
			}
		})
	}

	t.Run("MCP on the gateway", func(t *testing.T) {
		s := setup("mcp-agent", FrameworkMCP, EnforcementGateway, ptr(DeploymentSelfHosted), &node.ID, &pol.ID)
		f := files(s)
		var client struct {
			MCPServers map[string]struct{ Type, URL string } `json:"mcpServers"`
		}
		ok(t, json.Unmarshal([]byte(f["mcp.json"].Content), &client))
		if got := client.MCPServers["mcp-agent"]; got.URL != "http://127.0.0.1:1/mcp/mcp-agent" || got.Type != "http" {
			t.Errorf("mcp.json: %+v", client)
		}
		// The proxy needs an upstream, and the entry says where it comes from.
		t.Setenv("AGENTGATE_MCP_UPSTREAM", "http://mcp-server:9000/mcp")
		cfg := loadPolicy(t, f["policy.yaml"].Content)
		if cfg.MCP.Upstreams["default"] != "http://mcp-server:9000/mcp" || len(cfg.Agents) != 1 {
			t.Errorf("upstreams %v, agents %v", cfg.MCP.Upstreams, cfg.Agents)
		}
		steps, _ := json.Marshal(s.Steps)
		has(t, "steps", string(steps), "AGENTGATE_MCP_UPSTREAM", "http://127.0.0.1:1/mcp/mcp-agent")
	})

	for _, c := range []struct{ framework, pkg string }{
		{FrameworkOpenAI, "agentgate-py\n"},
		{FrameworkLangChain, "agentgate-py[langchain]\n"},
	} {
		t.Run(c.framework+" in-process", func(t *testing.T) {
			s := setup(c.framework+"-sdk", c.framework, EnforcementSDK, nil, nil, &pol.ID)
			if !strings.HasSuffix(s.Summary, " · Python SDK") {
				t.Errorf("summary %q: no deployment target for the in-process engine", s.Summary)
			}
			f := files(s)
			if f["requirements.txt"].Content != c.pkg {
				t.Errorf("requirements.txt: %q", f["requirements.txt"].Content)
			}
			has(t, "agent.py", f["agent.py"].Content, "agentgate.protect_all()", "with agentgate.scope(",
				`task="Summarize \"Q4\" revenue."`, `allowed_operations=["read"]`, `allowed_resources=["sales", "q\"3"]`,
				`deny_operations=["delete"]`, "max_rate=60", `agent_id="`+c.framework+`-sdk"`)
			if _, found := f["policy.yaml"]; found || len(f) != 2 {
				t.Errorf("files %v: the in-process engine reads no gateway policy file", f)
			}
			steps, _ := json.Marshal(s.Steps)
			has(t, "steps", string(steps), "do not appear in Activity")
		})
	}

	t.Run("in-process with no policy", func(t *testing.T) {
		s := setup("loose-sdk", FrameworkOpenAI, EnforcementSDK, nil, nil, nil)
		py := files(s)["agent.py"].Content
		has(t, "agent.py", py, "with agentgate.scope(", `agent_id="loose-sdk"`)
		if strings.Contains(py, "allowed_") || strings.Contains(py, "max_rate") {
			t.Errorf("a scope was invented for an agent with no policy:\n%s", py)
		}
		steps, _ := json.Marshal(s.Steps)
		has(t, "steps", string(steps), "Assign a policy")
	})

	t.Run("the preview validates like a create, minus name and project", func(t *testing.T) {
		in := AgentInput{AgentID: "x", Framework: FrameworkMCP, Enforcement: EnforcementSDK}
		if f := a.fail("POST", "/api/v1/agents/setup-preview", in, 422, "validation_failed"); f["enforcement"] == "" || f["name"] != "" {
			t.Errorf("fields %v", f)
		}
		in = gatewayAgent("", "x")
		in.PolicyID = ptr("nope")
		if f := a.fail("POST", "/api/v1/agents/setup-preview", in, 422, "validation_failed"); f["policy_id"] == "" {
			t.Errorf("fields %v", f)
		}
		var before, after struct{ Agents []Agent }
		a.call("GET", "/api/v1/agents", nil, 200, &before)
		a.call("POST", "/api/v1/agents/setup-preview", gatewayAgent("", "never-stored"), 200, nil)
		a.call("GET", "/api/v1/agents", nil, 200, &after)
		if len(after.Agents) != len(before.Agents) {
			t.Error("a preview stored an agent")
		}
	})
}
