package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/arhaamatiq/agentgate/gateway/internal/audit"
	"github.com/arhaamatiq/agentgate/gateway/internal/judge"
	"github.com/arhaamatiq/agentgate/gateway/internal/rules"
	"github.com/arhaamatiq/agentgate/gateway/internal/state"
)

func tenureConfig() *Config {
	c := DefaultConfig()
	c.Feed.Enabled = true
	c.Tools = map[string]rules.RegisteredTool{
		"read_employee":   {ActionType: "read", ResourceKey: "employee"},
		"renew_access":    {ActionType: "write", ResourceKey: "resource"},
		"transfer_access": {ActionType: "write", ResourceKey: "resource"},
		"grant_admin":     {ActionType: "write", ResourceKey: "resource"},
	}
	c.Agents = map[string]AgentPolicy{
		"iam-agent": {
			Scope: rules.Scope{
				Task:              "resolve employee access requests",
				AllowedOperations: []string{"read", "write"},
				AllowedResources:  []string{"eng", "corp"},
			},
			Tenure: &AgentTenure{
				VersionKey:        "iam-agent|gpt-4o|p1|t1|pol1",
				AuditRate:         0.20,
				RiskHoldThreshold: 0.75,
				ToolCategories: map[string]string{
					"renew_access":    "standard_renewal",
					"transfer_access": "employee_transfer",
					"grant_admin":     "privileged_admin",
				},
				Autonomous: []string{"standard_renewal"},
				Supervised: []string{"employee_transfer"},
				Frozen:     []string{"privileged_admin"},
			},
		},
	}
	return c
}

func TestTenureEnforcementAndApprovals(t *testing.T) {
	j := &fakeJudge{res: judge.Result{Allow: true, Policy: "llm_judge", Severity: "low", Reasoning: "ok"}}
	sink := &memSink{}
	g := New(tenureConfig(), j, state.NewMemory(), sink, NewMetrics())
	ctx := context.Background()

	// Ungoverned read tool passes through without Tenure metadata.
	r := g.Decide(ctx, check("iam-agent", "read_employee", `{"employee":"eng-1"}`))
	if r.Verdict != "allow" || r.TenureTier != "" {
		t.Fatalf("ungoverned tool got %+v", r)
	}

	// Autonomous category executes directly.
	r = g.Decide(ctx, check("iam-agent", "renew_access", `{"resource":"eng-repo"}`))
	if r.Verdict != "allow" || r.TenureTier != "autonomous" || r.TenureDecision != "execute" || r.TenureCategory != "standard_renewal" {
		t.Fatalf("autonomous call got %+v", r)
	}

	// Risk score can only increase scrutiny: high risk forces hold even on an autonomous category.
	hi := 0.85
	req := check("iam-agent", "renew_access", `{"resource":"eng-repo"}`)
	req.RiskScore = &hi
	r = g.Decide(ctx, req)
	if r.Verdict != "hold" || r.Policy != "tenure_risk_hold" || r.TenureDecision != "hold" {
		t.Fatalf("high-risk autonomous call got %+v", r)
	}

	// A low risk score never overrides an AgentGate policy block.
	lo := 0.01
	blocked := check("iam-agent", "renew_access", `{"resource":"payroll-secret"}`)
	blocked.RiskScore = &lo
	r = g.Decide(ctx, blocked)
	if r.Verdict != "block" || r.TenureDecision != "block" {
		t.Fatalf("out-of-scope call with low risk got %+v", r)
	}

	// Supervised category holds until a bound single-use approval is presented.
	args := `{"resource":"corp-vpn"}`
	r = g.Decide(ctx, check("iam-agent", "transfer_access", args))
	if r.Verdict != "hold" || r.Policy != "tenure_hold" || r.TenureTier != "supervised" {
		t.Fatalf("supervised call got %+v", r)
	}

	// Frozen category always holds without approval.
	r = g.Decide(ctx, check("iam-agent", "grant_admin", `{"resource":"corp-iam"}`))
	if r.Verdict != "hold" || r.Policy != "tenure_frozen" || r.TenureTier != "frozen" {
		t.Fatalf("frozen call got %+v", r)
	}

	// Grant a single-use approval bound to exact args.
	ap := g.GrantApproval(Approval{
		AgentID:    "iam-agent",
		ToolName:   "transfer_access",
		ArgsSHA256: audit.ArgsDigest([]byte(args)),
		Reviewer:   "sec-lead",
		ExpiresAt:  time.Now().UTC().Add(5 * time.Minute),
	})

	// Presenting that approval for DIFFERENT arguments must fail closed (hold).
	wrongArgs := check("iam-agent", "transfer_access", `{"resource":"corp-prod"}`)
	wrongArgs.ApprovalID = ap.ID
	r = g.Decide(ctx, wrongArgs)
	if r.Verdict != "hold" {
		t.Fatalf("mismatched approval was accepted: %+v", r)
	}

	// Presenting it for the exact matching arguments succeeds once.
	exact := check("iam-agent", "transfer_access", args)
	exact.ApprovalID = ap.ID
	r = g.Decide(ctx, exact)
	if r.Verdict != "allow" || r.ApprovalID != ap.ID || r.TenureDecision != "execute" {
		t.Fatalf("bound approval failed: %+v", r)
	}

	// Replaying the same single-use approval must fail closed (hold).
	replay := check("iam-agent", "transfer_access", args)
	replay.ApprovalID = ap.ID
	r = g.Decide(ctx, replay)
	if r.Verdict != "hold" {
		t.Fatalf("replayed approval succeeded: %+v", r)
	}
}

func TestGatewayApprovalsHTTPAndMCPHold(t *testing.T) {
	cfg := tenureConfig()
	cfg.MCP.Upstreams = map[string]string{"default": "http://127.0.0.1:1"}
	j := &fakeJudge{res: judge.Result{Allow: true, Policy: "llm_judge", Severity: "low", Reasoning: "ok"}}
	g := New(cfg, j, state.NewMemory(), audit.Discard{}, NewMetrics())
	srv := httptest.NewServer(g.Handler())
	defer srv.Close()

	// MCP call to a supervised tool is held before reaching upstream.
	mcpBody := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"transfer_access","arguments":{"resource":"corp-vpn"}}}`
	resp, err := http.Post(srv.URL+"/mcp/iam-agent", "application/json", strings.NewReader(mcpBody))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var rpc struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&rpc); err != nil {
		t.Fatal(err)
	}
	if !rpc.Result.IsError || len(rpc.Result.Content) == 0 || !strings.Contains(rpc.Result.Content[0].Text, "Held for approval") {
		t.Fatalf("unexpected MCP hold response: %+v", rpc)
	}

	// Feed filter accepts verdict=hold.
	resp2, err := http.Get(srv.URL + "/v1/decisions?verdict=hold")
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("feed verdict=hold returned %d", resp2.StatusCode)
	}
	var feedResp struct {
		Decisions []audit.Event `json:"decisions"`
	}
	if err := json.NewDecoder(resp2.Body).Decode(&feedResp); err != nil {
		t.Fatal(err)
	}
	if len(feedResp.Decisions) != 1 || feedResp.Decisions[0].Verdict != "hold" {
		t.Fatalf("expected 1 held decision in feed, got %+v", feedResp.Decisions)
	}

	// Grant approval over HTTP.
	args := `{"resource":"corp-vpn"}`
	apReq, _ := json.Marshal(grantApprovalRequest{
		AgentID:    "iam-agent",
		ToolName:   "transfer_access",
		ArgsSHA256: audit.ArgsDigest([]byte(args)),
		Reviewer:   "alice",
	})
	resp3, err := http.Post(srv.URL+"/v1/approvals", "application/json", bytes.NewReader(apReq))
	if err != nil {
		t.Fatal(err)
	}
	defer resp3.Body.Close()
	if resp3.StatusCode != http.StatusCreated {
		t.Fatalf("POST /v1/approvals returned %d", resp3.StatusCode)
	}
	var granted Approval
	if err := json.NewDecoder(resp3.Body).Decode(&granted); err != nil {
		t.Fatal(err)
	}
	if granted.ID == "" {
		t.Fatal("missing approval_id")
	}

	// Idempotent redelivery with identical approval_id and binding returns 200 OK.
	apDup, _ := json.Marshal(grantApprovalRequest{
		ApprovalID: granted.ID,
		AgentID:    "iam-agent",
		ToolName:   "transfer_access",
		ArgsSHA256: audit.ArgsDigest([]byte(args)),
		Reviewer:   "alice",
	})
	respDup, err := http.Post(srv.URL+"/v1/approvals", "application/json", bytes.NewReader(apDup))
	if err != nil {
		t.Fatal(err)
	}
	defer respDup.Body.Close()
	if respDup.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on idempotent redelivery, got %d", respDup.StatusCode)
	}

	// Conflicting redelivery with same approval_id and different args_sha256 returns 409 Conflict.
	apConf, _ := json.Marshal(grantApprovalRequest{
		ApprovalID: granted.ID,
		AgentID:    "iam-agent",
		ToolName:   "transfer_access",
		ArgsSHA256: audit.ArgsDigest([]byte(`{"resource":"prod-root"}`)),
		Reviewer:   "alice",
	})
	respConf, err := http.Post(srv.URL+"/v1/approvals", "application/json", bytes.NewReader(apConf))
	if err != nil {
		t.Fatal(err)
	}
	defer respConf.Body.Close()
	if respConf.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on conflicting approval_id reuse, got %d", respConf.StatusCode)
	}
}

func TestDurableFileApprovalStoreSurvivesRestartAndNeverResurrectsConsumed(t *testing.T) {
	path := t.TempDir() + "/approvals.json"
	st1, err := state.NewFileMemory(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &Config{
		Tools: map[string]rules.RegisteredTool{"renew_access": {ActionType: "write", ResourceKey: "resource"}},
		Agents: map[string]AgentPolicy{
			"iam": {
				Scope: rules.Scope{Task: "renew", AllowedOperations: []string{"write"}, AllowedResources: []string{"vpn", "/corp"}},
				Tenure: &AgentTenure{
					VersionKey:     "iam|m1|p1|t1|pol1",
					ToolCategories: map[string]string{"renew_access": "standard_renewal"},
					Supervised:     []string{"standard_renewal"},
				},
			},
		},
	}
	g1 := New(cfg, &fakeJudge{res: judge.Result{Allow: true}}, st1, audit.Discard{}, NewMetrics())
	args := `{"resource":"vpn","path":"/corp/vpn"}`
	ap, created, err := g1.GrantApprovalContext(context.Background(), Approval{
		ID:         "ap-durable-1",
		AgentID:    "iam",
		ToolName:   "renew_access",
		ArgsSHA256: audit.ArgsDigest([]byte(args)),
		Reviewer:   "bob",
	})
	if err != nil || !created {
		t.Fatalf("grant: %v created=%v", err, created)
	}
	res1 := g1.Decide(context.Background(), &CheckRequest{
		AgentID: "iam", ToolName: "renew_access", Arguments: json.RawMessage(args), ApprovalID: ap.ID,
	})
	if res1.Verdict != "allow" {
		t.Fatalf("first use should allow, got %+v", res1)
	}

	// Simulate gateway restart by opening a fresh FileMemory on the same path.
	st2, err := state.NewFileMemory(path)
	if err != nil {
		t.Fatal(err)
	}
	g2 := New(cfg, &fakeJudge{res: judge.Result{Allow: true}}, st2, audit.Discard{}, NewMetrics())

	// Redelivering an already-consumed approval_id must not reset Used=false.
	reAp, created2, err := g2.GrantApprovalContext(context.Background(), Approval{
		ID:         "ap-durable-1",
		AgentID:    "iam",
		ToolName:   "renew_access",
		ArgsSHA256: audit.ArgsDigest([]byte(args)),
		Reviewer:   "bob",
	})
	if err != nil || created2 || !reAp.Used {
		t.Fatalf("expected existing used approval after restart redelivery, got %+v created=%v err=%v", reAp, created2, err)
	}
	res2 := g2.Decide(context.Background(), &CheckRequest{
		AgentID: "iam", ToolName: "renew_access", Arguments: json.RawMessage(args), ApprovalID: ap.ID,
	})
	if res2.Verdict != "hold" {
		t.Fatalf("consumed approval must remain rejected across restart, got %+v", res2)
	}
}
