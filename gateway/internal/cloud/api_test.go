package cloud

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestMeta(t *testing.T) {
	a, _ := newAPI(t, Options{Version: "1.2.3"})
	var meta struct {
		Version, Auth, Store string
		Workspace            Workspace
		PolicyOperations     []operation `json:"policy_operations"`
	}
	a.call("GET", "/api/v1/meta", nil, 200, &meta)
	if meta.Version != "1.2.3" || meta.Auth != "open" || meta.Store != "memory" ||
		meta.Workspace.Name != "Personal" || meta.Workspace.Kind != "personal" || meta.Workspace.ID == "" {
		t.Fatalf("got %+v", meta)
	}
	var ids []string
	for _, op := range meta.PolicyOperations {
		if op.Description == "" {
			t.Errorf("operation %q has no description", op.ID)
		}
		ids = append(ids, op.ID)
	}
	// The operation classes of docs/policies.md.
	want := []string{"read", "write", "send", "export", "deploy", "config", "execute", "destructive", "http"}
	if !reflect.DeepEqual(ids, want) {
		t.Fatalf("operations %v, want %v", ids, want)
	}

	locked, _ := newAPI(t, Options{AdminToken: "tok"})
	locked.call("GET", "/api/v1/meta", nil, 200, &meta)
	if meta.Auth != "token" {
		t.Fatalf("auth %q with an admin token set, want token", meta.Auth)
	}
	if status, raw := a.do("GET", "/healthz", nil); status != 200 || string(raw) != "ok\n" {
		t.Fatalf("healthz: %d %q", status, raw)
	}
}

func TestProjects(t *testing.T) {
	a, _ := newAPI(t, Options{})
	var list struct{ Projects []Project }
	a.call("GET", "/api/v1/projects", nil, 200, &list)
	if list.Projects == nil || len(list.Projects) != 0 {
		t.Fatalf("an empty workspace must list [], got %#v", list.Projects)
	}

	var p Project
	a.call("POST", "/api/v1/projects", `{"name": "  Research Infrastructure ", "description": "agents for research"}`, 201, &p)
	if p.ID == "" || p.Name != "Research Infrastructure" || p.Description != "agents for research" ||
		p.CreatedAt.IsZero() || !p.CreatedAt.Equal(p.UpdatedAt) {
		t.Fatalf("got %+v", p)
	}

	// A partial update keeps what it does not mention.
	var patched Project
	a.call("PATCH", "/api/v1/projects/"+p.ID, `{"name": "Research"}`, 200, &patched)
	if patched.Name != "Research" || patched.Description != "agents for research" || patched.UpdatedAt.Before(p.UpdatedAt) {
		t.Fatalf("got %+v", patched)
	}
	var got Project
	a.call("GET", "/api/v1/projects/"+p.ID, nil, 200, &got)
	if got.Name != "Research" {
		t.Fatalf("the update was not stored: %+v", got)
	}

	if f := a.fail("POST", "/api/v1/projects", `{"description": "no name"}`, 422, "validation_failed"); f["name"] == "" {
		t.Fatalf("fields %v, want a message for name", f)
	}
	if f := a.fail("PATCH", "/api/v1/projects/"+p.ID, map[string]string{"name": strings.Repeat("x", 81)}, 422, "validation_failed"); f["name"] == "" {
		t.Fatalf("fields %v, want a message for name", f)
	}
	a.fail("POST", "/api/v1/projects", `{"name": `, 400, "bad_request")
	a.fail("POST", "/api/v1/projects", `{"name": 7}`, 400, "bad_request")
	a.fail("GET", "/api/v1/projects/nope", nil, 404, "not_found")
	a.fail("PATCH", "/api/v1/projects/nope", `{}`, 404, "not_found")
	a.fail("DELETE", "/api/v1/projects/nope", nil, 404, "not_found")
	a.fail("GET", "/api/v1/nope", nil, 404, "not_found")
	a.fail("POST", "/api/v1/projects", `{"name": "`+strings.Repeat("x", maxBody)+`"}`, 400, "bad_request")

	// A project with agents cannot be deleted from under them.
	ag := a.agent(gatewayAgent(p.ID, "research-agent"))
	a.call("GET", "/api/v1/projects", nil, 200, &list)
	if len(list.Projects) != 1 || list.Projects[0].AgentCount != 1 {
		t.Fatalf("got %+v", list.Projects)
	}
	a.fail("DELETE", "/api/v1/projects/"+p.ID, nil, 409, "conflict")
	a.call("DELETE", "/api/v1/agents/"+ag.ID, nil, 204, nil)
	a.call("DELETE", "/api/v1/projects/"+p.ID, nil, 204, nil)
	a.fail("GET", "/api/v1/projects/"+p.ID, nil, 404, "not_found")
}

func TestAgentValidation(t *testing.T) {
	a, _ := newAPI(t, Options{})
	p := a.project("Research")
	pol := a.policy(PolicyInput{Name: "read only", AllowedOperations: []string{"read"}})
	node := a.node("local", "http://127.0.0.1:1") // nothing listens there: registered as offline

	// Every combination the registry calls available is accepted.
	for i, c := range []struct {
		framework, enforcement string
		deployment             *string
	}{
		{FrameworkAgentFramework, EnforcementGateway, ptr(DeploymentAzure)},
		{FrameworkOpenAI, EnforcementGateway, ptr(DeploymentLocal)},
		{FrameworkLangChain, EnforcementGateway, ptr(DeploymentSelfHosted)},
		{FrameworkMCP, EnforcementGateway, ptr(DeploymentLocal)},
		{FrameworkOpenAI, EnforcementSDK, nil},
		{FrameworkLangChain, EnforcementSDK, nil},
	} {
		in := AgentInput{ProjectID: p.ID, Name: "Agent", AgentID: "agent-" + string(rune('a'+i)),
			Framework: c.framework, Enforcement: c.enforcement, Deployment: c.deployment}
		if got := a.agent(in); got.Framework != c.framework || got.Enforcement != c.enforcement ||
			!reflect.DeepEqual(got.Deployment, c.deployment) || got.NodeID != nil || got.PolicyID != nil {
			t.Errorf("%s + %s: got %+v", c.framework, c.enforcement, got)
		}
	}

	valid := gatewayAgent(p.ID, "ok-agent")
	valid.NodeID, valid.PolicyID = &node.ID, &pol.ID
	stored := a.agent(valid)
	if !reflect.DeepEqual(stored.NodeID, &node.ID) || !reflect.DeepEqual(stored.PolicyID, &pol.ID) {
		t.Fatalf("got %+v", stored)
	}

	for name, c := range map[string]struct {
		edit  func(*AgentInput)
		field string
	}{
		"no name":                    {func(in *AgentInput) { in.Name = " " }, "name"},
		"no agent id":                {func(in *AgentInput) { in.AgentID = "" }, "agent_id"},
		"uppercase agent id":         {func(in *AgentInput) { in.AgentID = "Research" }, "agent_id"},
		"agent id with a space":      {func(in *AgentInput) { in.AgentID = "my agent" }, "agent_id"},
		"agent id starting with -":   {func(in *AgentInput) { in.AgentID = "-agent" }, "agent_id"},
		"agent id of 64 characters":  {func(in *AgentInput) { in.AgentID = strings.Repeat("a", 64) }, "agent_id"},
		"agent id already taken":     {func(in *AgentInput) { in.AgentID = "ok-agent" }, "agent_id"},
		"task with a dollar sign":    {func(in *AgentInput) { in.Task = "spend $5" }, "task"},
		"task on two lines":          {func(in *AgentInput) { in.Task = "one\ntwo" }, "task"},
		"unknown framework":          {func(in *AgentInput) { in.Framework = "crewai" }, "framework"},
		"no framework":               {func(in *AgentInput) { in.Framework = "" }, "framework"},
		"unknown enforcement":        {func(in *AgentInput) { in.Enforcement = "wasm" }, "enforcement"},
		"planned deployment":         {func(in *AgentInput) { in.Deployment = ptr("aws") }, "deployment"},
		"unknown deployment":         {func(in *AgentInput) { in.Deployment = ptr("moon") }, "deployment"},
		"gateway with no deployment": {func(in *AgentInput) { in.Deployment = nil }, "deployment"},
		"Agent Framework in-process": {func(in *AgentInput) { in.Enforcement, in.Deployment = EnforcementSDK, nil }, "enforcement"},
		"MCP in-process": {func(in *AgentInput) {
			in.Framework, in.Enforcement, in.Deployment = FrameworkMCP, EnforcementSDK, nil
		}, "enforcement"},
		"in-process with a deployment": {func(in *AgentInput) { in.Framework, in.Enforcement = FrameworkOpenAI, EnforcementSDK }, "deployment"},
		"in-process with a node": {func(in *AgentInput) {
			in.Framework, in.Enforcement, in.Deployment, in.NodeID = FrameworkOpenAI, EnforcementSDK, nil, &node.ID
		}, "node_id"},
		"no project":      {func(in *AgentInput) { in.ProjectID = "" }, "project_id"},
		"missing project": {func(in *AgentInput) { in.ProjectID = "nope" }, "project_id"},
		"missing node":    {func(in *AgentInput) { in.NodeID = ptr("nope") }, "node_id"},
		"missing policy":  {func(in *AgentInput) { in.PolicyID = ptr("nope") }, "policy_id"},
	} {
		in := gatewayAgent(p.ID, "new-agent")
		c.edit(&in)
		if f := a.fail("POST", "/api/v1/agents", in, 422, "validation_failed"); f[c.field] == "" || len(f) != 1 {
			t.Errorf("%s: fields %v, want exactly a message for %s", name, f, c.field)
		}
	}

	var list struct{ Agents []Agent }
	a.call("GET", "/api/v1/agents", nil, 200, &list)
	if len(list.Agents) != 7 {
		t.Fatalf("%d agents stored, want the 7 valid ones: a rejected agent must not be stored", len(list.Agents))
	}
}

func TestAgentUpdate(t *testing.T) {
	a, _ := newAPI(t, Options{})
	p, other := a.project("One"), a.project("Two")
	pol := a.policy(PolicyInput{Name: "read only", AllowedOperations: []string{"read"}})
	in := gatewayAgent(p.ID, "research-agent")
	in.PolicyID = &pol.ID
	ag := a.agent(in)
	a.agent(gatewayAgent(other.ID, "analysis-agent"))

	// Absent keeps a value; an explicit null (or "") clears an optional one.
	var got Agent
	a.call("PATCH", "/api/v1/agents/"+ag.ID, `{"name": "Research Agent"}`, 200, &got)
	if got.Name != "Research Agent" || !reflect.DeepEqual(got.PolicyID, &pol.ID) || got.AgentID != "research-agent" {
		t.Fatalf("got %+v", got)
	}
	a.call("PATCH", "/api/v1/agents/"+ag.ID, `{"policy_id": null}`, 200, &got)
	if got.PolicyID != nil || got.Name != "Research Agent" {
		t.Fatalf("null must clear the policy and nothing else: %+v", got)
	}
	a.call("PATCH", "/api/v1/agents/"+ag.ID, map[string]any{"policy_id": pol.ID}, 200, nil)
	a.call("PATCH", "/api/v1/agents/"+ag.ID, `{"policy_id": ""}`, 200, &got)
	if got.PolicyID != nil {
		t.Fatalf("an empty string must clear the policy: %+v", got)
	}

	// Moving to the in-process engine has to drop the deployment too.
	if f := a.fail("PATCH", "/api/v1/agents/"+ag.ID, `{"framework": "openai-sdk", "enforcement": "python-sdk"}`,
		422, "validation_failed"); f["deployment"] == "" {
		t.Fatalf("fields %v", f)
	}
	a.call("PATCH", "/api/v1/agents/"+ag.ID, `{"framework": "openai-sdk", "enforcement": "python-sdk", "deployment": null}`, 200, &got)
	if got.Enforcement != EnforcementSDK || got.Deployment != nil {
		t.Fatalf("got %+v", got)
	}

	// Its own agent_id is not a clash; another agent's is.
	a.call("PATCH", "/api/v1/agents/"+ag.ID, `{"agent_id": "research-agent"}`, 200, nil)
	if f := a.fail("PATCH", "/api/v1/agents/"+ag.ID, `{"agent_id": "analysis-agent"}`, 422, "validation_failed"); f["agent_id"] == "" {
		t.Fatalf("fields %v", f)
	}

	var list struct{ Agents []Agent }
	a.call("GET", "/api/v1/agents?project_id="+other.ID, nil, 200, &list)
	if len(list.Agents) != 1 || list.Agents[0].AgentID != "analysis-agent" {
		t.Fatalf("project filter: got %+v", list.Agents)
	}
	a.fail("GET", "/api/v1/agents/nope", nil, 404, "not_found")
	a.fail("GET", "/api/v1/agents/nope/setup", nil, 404, "not_found")
	a.fail("PATCH", "/api/v1/agents/nope", `{}`, 404, "not_found")
	a.fail("DELETE", "/api/v1/agents/nope", nil, 404, "not_found")
}

func TestPolicies(t *testing.T) {
	a, _ := newAPI(t, Options{})
	var p Policy
	a.call("POST", "/api/v1/policies", `{"name": "Support", "allowed_operations": [" read ", "send", "read", ""],
		"allowed_resources": ["tickets", "support@company.com"], "max_rate": 120}`, 201, &p)
	// Trimmed, de-duplicated, blanks dropped; omitted lists are empty arrays.
	if !reflect.DeepEqual(p.AllowedOperations, []string{"read", "send"}) ||
		!reflect.DeepEqual(p.AllowedResources, []string{"tickets", "support@company.com"}) ||
		p.DenyOperations == nil || len(p.DenyOperations) != 0 || p.MaxRate != 120 {
		t.Fatalf("got %+v", p)
	}
	if _, raw := a.do("GET", "/api/v1/policies/"+p.ID, nil); !strings.Contains(string(raw), `"deny_operations":[]`) {
		t.Fatalf("an empty list must be [] in JSON: %s", raw)
	}

	var patched Policy
	a.call("PATCH", "/api/v1/policies/"+p.ID, `{"deny_operations": ["delete", "execute"]}`, 200, &patched)
	if !reflect.DeepEqual(patched.DenyOperations, []string{"delete", "execute"}) || patched.MaxRate != 120 ||
		!reflect.DeepEqual(patched.AllowedOperations, []string{"read", "send"}) {
		t.Fatalf("got %+v", patched)
	}

	for body, field := range map[string]string{
		`{"allowed_operations": ["read"]}`:                                       "name",
		`{"name": "x", "max_rate": -1}`:                                          "max_rate",
		`{"name": "x", "allowed_resources": ["${HOME}/secrets"]}`:                "allowed_resources",
		`{"name": "x", "allowed_operations": ["a\nb"]}`:                          "allowed_operations",
		`{"name": "x", "deny_operations": ["` + strings.Repeat("d", 201) + `"]}`: "deny_operations",
	} {
		if f := a.fail("POST", "/api/v1/policies", body, 422, "validation_failed"); f[field] == "" {
			t.Errorf("%s: fields %v, want a message for %s", body, f, field)
		}
	}

	// Assigned policies cannot be deleted from under their agents.
	proj := a.project("P")
	in := gatewayAgent(proj.ID, "support-agent")
	in.PolicyID = &p.ID
	ag := a.agent(in)
	var list struct{ Policies []Policy }
	a.call("GET", "/api/v1/policies", nil, 200, &list)
	if len(list.Policies) != 1 || list.Policies[0].AgentCount != 1 {
		t.Fatalf("got %+v", list.Policies)
	}
	a.fail("DELETE", "/api/v1/policies/"+p.ID, nil, 409, "conflict")
	a.call("PATCH", "/api/v1/agents/"+ag.ID, `{"policy_id": null}`, 200, nil)
	a.call("DELETE", "/api/v1/policies/"+p.ID, nil, 204, nil)
	a.fail("GET", "/api/v1/policies/"+p.ID, nil, 404, "not_found")
	a.fail("GET", "/api/v1/policies/"+p.ID+"/yaml", nil, 404, "not_found")
}

func TestNodeValidationAndToken(t *testing.T) {
	a, _ := newAPI(t, Options{})
	for body, field := range map[string]string{
		`{"url": "http://h", "deployment": "local"}`:                       "name",
		`{"name": "n", "deployment": "local"}`:                             "url",
		`{"name": "n", "url": "h:8080", "deployment": "local"}`:            "url",
		`{"name": "n", "url": "ftp://h", "deployment": "local"}`:           "url",
		`{"name": "n", "url": "http://user:pw@h", "deployment": "local"}`:  "url",
		`{"name": "n", "url": "http://h/?token=x", "deployment": "local"}`: "url",
		`{"name": "n", "url": "http://h"}`:                                 "deployment",
		`{"name": "n", "url": "http://h", "deployment": "gcp"}`:            "deployment",
		`{"name": "n", "url": "http://h", "deployment": "python-sdk"}`:     "deployment",
	} {
		if f := a.fail("POST", "/api/v1/nodes", body, 422, "validation_failed"); f[field] == "" {
			t.Errorf("%s: fields %v, want a message for %s", body, f, field)
		}
	}

	status, raw := a.do("POST", "/api/v1/nodes", `{"name": "edge", "url": "http://127.0.0.1:1/", "deployment": "azure", "token": "s3cret"}`)
	var n nodeView
	if err := json.Unmarshal(raw, &n); status != 201 || err != nil {
		t.Fatalf("%d %s", status, raw)
	}
	// The token is write-only, and the URL is stored without its trailing slash.
	if strings.Contains(string(raw), "s3cret") || !n.HasToken || n.URL != "http://127.0.0.1:1" || n.Deployment != DeploymentAzure {
		t.Fatalf("got %s", raw)
	}
	for _, path := range []string{"/api/v1/nodes", "/api/v1/nodes/" + n.ID} {
		if _, raw := a.do("GET", path, nil); strings.Contains(string(raw), "s3cret") || !strings.Contains(string(raw), `"has_token":true`) {
			t.Fatalf("%s: %s", path, raw)
		}
	}

	// A PATCH without a token keeps it; an empty one clears it.
	a.call("PATCH", "/api/v1/nodes/"+n.ID, `{"name": "edge-2"}`, 200, &n)
	if n.Name != "edge-2" || !n.HasToken {
		t.Fatalf("got %+v", n)
	}
	a.call("PATCH", "/api/v1/nodes/"+n.ID, `{"token": ""}`, 200, &n)
	if n.HasToken || n.Name != "edge-2" {
		t.Fatalf("got %+v", n)
	}

	proj := a.project("P")
	in := gatewayAgent(proj.ID, "edge-agent")
	in.NodeID = &n.ID
	ag := a.agent(in)
	a.fail("DELETE", "/api/v1/nodes/"+n.ID, nil, 409, "conflict")
	a.call("DELETE", "/api/v1/agents/"+ag.ID, nil, 204, nil)
	a.call("DELETE", "/api/v1/nodes/"+n.ID, nil, 204, nil)
	for _, c := range [][2]string{{"GET", ""}, {"PATCH", ""}, {"DELETE", ""}, {"POST", "/check"}, {"GET", "/policy"}} {
		a.fail(c[0], "/api/v1/nodes/"+n.ID+c[1], `{}`, 404, "not_found")
	}
}

func TestAdminToken(t *testing.T) {
	a, _ := newAPI(t, Options{AdminToken: "let-me-in"})
	admin := a
	admin.token = "let-me-in"
	wrong := a
	wrong.token = "guess"

	p := admin.project("Research")
	ag := admin.agent(gatewayAgent(p.ID, "research-agent"))

	// Reads are open.
	for _, path := range []string{"/api/v1/meta", "/api/v1/projects", "/api/v1/agents", "/api/v1/agents/" + ag.ID + "/setup",
		"/api/v1/policies", "/api/v1/nodes", "/api/v1/integrations", "/api/v1/activity"} {
		a.call("GET", path, nil, 200, nil)
	}
	// Changes need the token.
	for _, c := range [][3]string{
		{"POST", "/api/v1/projects", `{"name": "x"}`},
		{"PATCH", "/api/v1/projects/" + p.ID, `{"name": "x"}`},
		{"DELETE", "/api/v1/agents/" + ag.ID, ""},
		{"POST", "/api/v1/policies", `{"name": "x"}`},
		{"POST", "/api/v1/nodes", `{"name": "n", "url": "http://h", "deployment": "local"}`},
		{"POST", "/api/v1/auth/check", ""},
	} {
		a.fail(c[0], c[1], c[2], 401, "unauthorized")
		wrong.fail(c[0], c[1], c[2], 401, "unauthorized")
	}
	var got Project
	a.call("GET", "/api/v1/projects/"+p.ID, nil, 200, &got)
	if got.Name != "Research" {
		t.Fatalf("a rejected request changed the project: %+v", got)
	}

	admin.call("POST", "/api/v1/auth/check", nil, 204, nil)
	admin.call("PATCH", "/api/v1/projects/"+p.ID, `{"name": "Renamed"}`, 200, nil)
	// The preview stores nothing, so it needs no token.
	a.call("POST", "/api/v1/agents/setup-preview", gatewayAgent("", "preview-agent"), 200, nil)

	open, _ := newAPI(t, Options{})
	open.call("POST", "/api/v1/auth/check", nil, 204, nil)
}

func TestRegistry(t *testing.T) {
	a, _ := newAPI(t, Options{})
	var reg Registry
	a.call("GET", "/api/v1/integrations", nil, 200, &reg)

	kinds := map[string]bool{}
	for _, k := range reg.Kinds {
		kinds[k.ID] = true
	}
	if !reflect.DeepEqual(kinds, map[string]bool{KindFramework: true, KindEnforcement: true, KindDeployment: true}) {
		t.Fatalf("kinds %v", kinds)
	}
	status := map[string]string{}
	for _, in := range reg.Integrations {
		if !kinds[in.Kind] || in.Name == "" || in.Summary == "" {
			t.Errorf("incomplete entry %+v", in)
		}
		if _, dup := status[in.Kind+"/"+in.ID]; dup {
			t.Errorf("duplicate entry %s/%s", in.Kind, in.ID)
		}
		status[in.Kind+"/"+in.ID] = in.Status
		switch in.Kind {
		case KindFramework:
			// Every framework names at least one engine, and only real, available ones.
			if len(in.Requires[KindEnforcement]) == 0 {
				t.Errorf("%s requires no enforcement engine", in.ID)
			}
			for _, e := range in.Requires[KindEnforcement] {
				if msg := reg.usable(KindEnforcement, e); msg != "" {
					t.Errorf("%s requires enforcement %q, which %s", in.ID, e, msg)
				}
			}
		case KindEnforcement:
			if in.Capabilities == nil {
				t.Errorf("%s has no capabilities", in.ID)
			}
		}
	}
	want := map[string]string{
		"framework/microsoft-agent-framework": "available", "framework/openai-sdk": "available",
		"framework/langchain": "available", "framework/mcp": "available",
		"enforcement/go-gateway": "available", "enforcement/python-sdk": "available",
		"deployment/azure": "available", "deployment/local": "available", "deployment/self-hosted": "available",
		"deployment/aws": "planned", "deployment/gcp": "planned",
	}
	if !reflect.DeepEqual(status, want) {
		t.Fatalf("registry %v,\nwant     %v", status, want)
	}
	gw, sdk := reg.get(KindEnforcement, EnforcementGateway), reg.get(KindEnforcement, EnforcementSDK)
	if !gw.Capabilities.NeedsNode || !gw.Capabilities.LiveActivity || sdk.Capabilities.NeedsNode || sdk.Capabilities.LiveActivity {
		t.Fatalf("capabilities: gateway %+v, sdk %+v", gw.Capabilities, sdk.Capabilities)
	}
	// What only the gateway can enforce.
	for _, id := range []string{FrameworkAgentFramework, FrameworkMCP} {
		if got := reg.get(KindFramework, id).Requires[KindEnforcement]; !reflect.DeepEqual(got, []string{EnforcementGateway}) {
			t.Errorf("%s requires %v, want the gateway only", id, got)
		}
	}
}

func TestWebApp(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		ok(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755))
		ok(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644))
	}
	write("index.html", "<!doctype html><title>AgentGate</title>")
	write("assets/app-3f9a.js", "console.log('app')")
	write("favicon.svg", "<svg/>")
	write("assets/geist-latin-wght-normal-1a2b.woff2", "wOF2")
	a, _ := newAPI(t, Options{WebDir: dir})

	get := func(method, path string) (*http.Response, string) {
		t.Helper()
		req, _ := http.NewRequest(method, a.base+path, nil)
		resp, err := http.DefaultTransport.RoundTrip(req) // no redirect following
		ok(t, err)
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
	// The app shell, for / and for the app's own routes. Never cached blindly.
	for _, path := range []string{"/", "/index.html", "/agents", "/agents/0193/setup", "/projects/"} {
		resp, body := get("GET", path)
		if resp.StatusCode != 200 || !strings.Contains(body, "<title>AgentGate</title>") ||
			resp.Header.Get("Cache-Control") != "no-cache" || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
			t.Errorf("%s: %d, cache %q, type %q, body %q", path, resp.StatusCode, resp.Header.Get("Cache-Control"),
				resp.Header.Get("Content-Type"), body)
		}
	}
	resp, body := get("GET", "/assets/app-3f9a.js")
	if resp.StatusCode != 200 || body != "console.log('app')" || !strings.Contains(resp.Header.Get("Cache-Control"), "immutable") ||
		resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("asset: %d, headers %v", resp.StatusCode, resp.Header)
	}
	if resp, _ := get("GET", "/assets/geist-latin-wght-normal-1a2b.woff2"); resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "font/woff2" {
		t.Errorf("font: %d, type %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	if resp, _ := get("GET", "/favicon.svg"); resp.StatusCode != 200 || resp.Header.Get("Cache-Control") != "no-cache" {
		t.Errorf("favicon: %d, cache %q", resp.StatusCode, resp.Header.Get("Cache-Control"))
	}
	// A missing asset is a 404, not the app shell; so is a miss under /api/.
	for _, path := range []string{"/assets/gone.js", "/logo.png", "/api/v1/nope", "/api/"} {
		if resp, body := get("GET", path); resp.StatusCode != 404 || strings.Contains(body, "<title>") {
			t.Errorf("%s: %d %q, want a 404 that is not the app", path, resp.StatusCode, body)
		}
	}
	if resp, body := get("GET", "/api/v1/nope"); !strings.Contains(body, `"not_found"`) || resp.Header.Get("Content-Type") != "application/json" {
		t.Errorf("an API miss must be a JSON error, got %q", body)
	}
	// Nothing outside the directory, and no writes.
	ok(t, os.WriteFile(filepath.Join(filepath.Dir(dir), "outside.txt"), []byte("secret"), 0o644))
	// (The router answers a dot-dot path by redirecting to the cleaned one.)
	if resp, _ := get("GET", "/../outside.txt"); resp.StatusCode != http.StatusTemporaryRedirect || resp.Header.Get("Location") != "/outside.txt" {
		t.Errorf("dot-dot path: %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	for _, path := range []string{"/outside.txt", "/assets/../../outside.txt", "/%2e%2e/outside.txt"} {
		if resp, body := get("GET", path); resp.StatusCode == 200 || strings.Contains(body, "secret") {
			t.Errorf("%s escaped the web directory: %d %q", path, resp.StatusCode, body)
		}
	}
	if resp, _ := get("POST", "/agents"); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST to the web app: %d, want 405", resp.StatusCode)
	}
	if resp, _ := get("HEAD", "/agents"); resp.StatusCode != 200 {
		t.Errorf("HEAD: %d", resp.StatusCode)
	}

	// Without a web directory there is no fallback at all.
	bare, _ := newAPI(t, Options{})
	if status, _ := bare.do("GET", "/agents", nil); status != 404 {
		t.Errorf("no web dir: GET /agents answered %d, want 404", status)
	}
}

func TestSeed(t *testing.T) {
	write := func(content string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "seed.json")
		ok(t, os.WriteFile(path, []byte(content), 0o644))
		return path
	}
	const good = `{
	  "policies": [{"name": "Read-only reporting", "allowed_operations": ["read"], "allowed_resources": ["sales"], "max_rate": 600}],
	  "nodes": [{"name": "reference-gateway", "url": "http://gateway:8080", "deployment": "azure", "token": "feed-token"}],
	  "projects": [{"name": "Reference deployment", "description": "The demo stack.", "agents": [
	    {"name": "Reporting Agent", "agent_id": "reporting-agent", "task": "Weekly sales report.",
	     "framework": "microsoft-agent-framework", "enforcement": "go-gateway", "deployment": "azure",
	     "node": "reference-gateway", "policy": "Read-only reporting"},
	    {"name": "Notebook Agent", "agent_id": "notebook-agent", "framework": "openai-sdk", "enforcement": "python-sdk"}]}]
	}`
	a, s := newAPI(t, Options{})
	applied, err := s.Seed(ctx, write(good))
	if err != nil || !applied {
		t.Fatalf("applied %v, err %v", applied, err)
	}
	var agents struct{ Agents []Agent }
	a.call("GET", "/api/v1/agents", nil, 200, &agents)
	nodes, _ := s.store.Nodes(ctx)
	policies, _ := s.store.Policies(ctx)
	if len(agents.Agents) != 2 || len(nodes) != 1 || len(policies) != 1 {
		t.Fatalf("%d agents, %d nodes, %d policies", len(agents.Agents), len(nodes), len(policies))
	}
	rep := agents.Agents[0]
	if rep.AgentID != "reporting-agent" || !reflect.DeepEqual(rep.NodeID, &nodes[0].ID) || !reflect.DeepEqual(rep.PolicyID, &policies[0].ID) {
		t.Fatalf("names were not resolved to ids: %+v", rep)
	}
	// Seeded nodes are not probed at boot; listing them checks them.
	if nodes[0].Token != "feed-token" || nodes[0].Status != StatusUnknown || nodes[0].LastCheckedAt != nil {
		t.Fatalf("got %+v", nodes[0])
	}

	// A workspace that already has data is left alone.
	if applied, err := s.Seed(ctx, write(`{"projects": [{"name": "Another"}]}`)); err != nil || applied {
		t.Fatalf("second seed: applied %v, err %v", applied, err)
	}

	// A bad file changes nothing, even when the mistake comes after valid records.
	for name, bad := range map[string]string{
		"unknown policy name": strings.Replace(good, `"policy": "Read-only reporting"`, `"policy": "Missing"`, 1),
		"unknown node name":   strings.Replace(good, `"node": "reference-gateway"`, `"node": "elsewhere"`, 1),
		"invalid combination": strings.Replace(good, `"framework": "openai-sdk"`, `"framework": "mcp"`, 1),
		"duplicate agent id":  strings.Replace(good, `"agent_id": "notebook-agent"`, `"agent_id": "reporting-agent"`, 1),
		"not JSON":            `{"projects": [`,
	} {
		_, fresh := newAPI(t, Options{})
		if applied, err := fresh.Seed(ctx, write(bad)); err == nil || applied {
			t.Errorf("%s: applied %v, err %v", name, applied, err)
		}
		projects, _ := fresh.store.Projects(ctx)
		pols, _ := fresh.store.Policies(ctx)
		if len(projects)+len(pols) != 0 {
			t.Errorf("%s: a rejected seed left %d projects and %d policies behind", name, len(projects), len(pols))
		}
	}
	if _, err := s.Seed(ctx, "/does/not/exist.json"); err != nil {
		t.Fatalf("a missing file must not matter once the workspace has data: %v", err)
	}
	_, fresh := newAPI(t, Options{})
	if _, err := fresh.Seed(ctx, "/does/not/exist.json"); err == nil {
		t.Fatal("a missing seed file for an empty workspace must be an error")
	}
}
