package cloud

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/arhaamatiq/agentgate/gateway/internal/gateway"
	"github.com/arhaamatiq/agentgate/gateway/internal/tenure"
)

func doJSON(t *testing.T, h http.Handler, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func TestStoreTenureAndApprovalsAndRuns(t *testing.T) {
	eachStore(t, func(t *testing.T, s Store) {
		p := putProject(t, s, 1, "iam")
		a := putAgent(t, s, 2, p.ID, "iam-bot")

		cats := []CategoryConfig{
			{Category: "standard_renewal", Eps: 0.10, AuditRate: 0.15, Tools: []string{"renew_access"}},
			{Category: "privileged_admin", Eps: 0.02, Frozen: true, AuditRate: 0.25, Tools: []string{"grant_admin"}},
		}
		ok(t, s.SetAgentCategories(ctx, a.ID, 0.05, 0.8, cats))
		alpha, rh, gotCats, err := s.AgentCategories(ctx, a.ID)
		ok(t, err)
		if alpha != 0.05 || rh != 0.8 || len(gotCats) != 2 {
			t.Fatalf("got alpha=%v rh=%v cats=%+v", alpha, rh, gotCats)
		}

		vk := VersionKeyFor(a, nil)
		// Send clean observations until standard_renewal graduates; check idempotency.
		var items []EvidenceInput
		for i := 0; i < 80; i++ {
			items = append(items, EvidenceInput{
				ObservationID: fmt.Sprintf("obs-%03d", i),
				Category:      "standard_renewal",
				Stream:        "observe",
				Failed:        false,
				Source:        "verifier",
			})
		}
		applied, skipped, quals, err := s.ApplyEvidence(ctx, a.ID, vk, items[:40])
		ok(t, err)
		if applied != 40 || skipped != 0 {
			t.Fatalf("batch 1: applied=%d skipped=%d", applied, skipped)
		}
		// Replay the first 10 observations: must be skipped idempotently.
		applied2, skipped2, _, err := s.ApplyEvidence(ctx, a.ID, vk, items[:10])
		ok(t, err)
		if applied2 != 0 || skipped2 != 10 {
			t.Fatalf("replay: applied=%d skipped=%d", applied2, skipped2)
		}
		// Advance until promotion (eps=0.10, K=2, alpha=0.05 -> promotion around ~60 clean obs).
		promoted := false
		for i := 40; i < 120 && !promoted; i++ {
			_, _, quals, err = s.ApplyEvidence(ctx, a.ID, vk, []EvidenceInput{{
				ObservationID: fmt.Sprintf("obs-%03d", i),
				Category:      "standard_renewal",
				Stream:        "observe",
				Failed:        false,
			}})
			ok(t, err)
			for _, q := range quals {
				if q.Category == "standard_renewal" && q.Tier == tenure.Autonomous {
					promoted = true
				}
			}
		}
		if !promoted {
			t.Fatalf("expected standard_renewal to graduate: %+v", quals)
		}
		// Frozen category never graduates even after 100 clean observations.
		var frozenItems []EvidenceInput
		for i := 0; i < 100; i++ {
			frozenItems = append(frozenItems, EvidenceInput{
				ObservationID: fmt.Sprintf("f-%03d", i),
				Category:      "privileged_admin",
				Stream:        "observe",
				Failed:        false,
			})
		}
		_, _, quals, err = s.ApplyEvidence(ctx, a.ID, vk, frozenItems)
		ok(t, err)
		for _, q := range quals {
			if q.Category == "privileged_admin" && q.Tier != tenure.Frozen {
				t.Fatalf("frozen category changed tier: %+v", q)
			}
		}
		// Audit failures revoke standard_renewal.
		revoked := false
		for i := 0; i < 40 && !revoked; i++ {
			_, _, quals, err = s.ApplyEvidence(ctx, a.ID, vk, []EvidenceInput{{
				ObservationID: fmt.Sprintf("aud-%03d", i),
				Category:      "standard_renewal",
				Stream:        "audit",
				Failed:        true,
			}})
			ok(t, err)
			for _, q := range quals {
				if q.Category == "standard_renewal" && q.Tier == tenure.Supervised && q.Cycle == 1 {
					revoked = true
				}
			}
		}
		if !revoked {
			t.Fatalf("expected audit failures to revoke: %+v", quals)
		}

		// A new version key starts over cleanly with zero evidence.
		otherQuals, err := s.Qualifications(ctx, a.ID, vk+"-v2")
		ok(t, err)
		for _, q := range otherQuals {
			if q.Category == "standard_renewal" && (q.N != 0 || q.Tier != tenure.Supervised) {
				t.Fatalf("new version key did not reset: %+v", q)
			}
		}

		// Approvals lifecycle.
		ap := Approval{
			ID: newID(), AgentID: a.AgentID, DecisionID: "dec-1", ToolName: "grant_admin",
			Category: "privileged_admin", ArgsSHA256: "abc123", Status: "pending", CreatedAt: at(10),
		}
		ok(t, s.CreateApproval(ctx, ap))
		pending, err := s.Approvals(ctx, "pending", a.AgentID)
		ok(t, err)
		if len(pending) != 1 || pending[0].ID != ap.ID {
			t.Fatalf("pending approvals: %+v", pending)
		}
		resolved, err := s.ResolveApproval(ctx, ap.ID, "approved", "sec-lead", "ticket verified", at(11))
		ok(t, err)
		if resolved.Status != "approved" || resolved.Reviewer != "sec-lead" || resolved.ResolvedAt == nil {
			t.Fatalf("resolved approval: %+v", resolved)
		}
		_, err = s.ResolveApproval(ctx, ap.ID, "rejected", "other", "", at(12))
		is(t, err, ErrAlreadyResolved)

		// Task runs lifecycle.
		tr := TaskRun{
			ID: newID(), AgentID: a.AgentID, ContractID: "t-100", Category: "standard_renewal",
			Title: "Renew VPN access for emp-42", Status: "verified", OutcomeVerified: true,
			Autonomous: true, Authority: json.RawMessage(`{"requester":"emp-42"}`),
			Changes:      json.RawMessage(`[{"resource":"vpn-eng","action":"renew"}]`),
			Verification: json.RawMessage(`{"passed":true}`),
			Steps:        json.RawMessage(`[{"tool":"renew_access","verdict":"allow"}]`),
			CreatedAt:    at(13), UpdatedAt: at(13),
		}
		ok(t, s.CreateTaskRun(ctx, tr))
		runs, err := s.TaskRuns(ctx, a.AgentID, "standard_renewal", "verified", 10)
		ok(t, err)
		if len(runs) != 1 || runs[0].ID != tr.ID {
			t.Fatalf("runs: %+v", runs)
		}
	})
}

func TestCloudTenureAPIAndNodePolicyYAML(t *testing.T) {
	srv := NewServer(NewMemoryStore(), Options{Version: "test"})
	h := srv.Handler()

	// Create project, node, policy, and agent with version metadata.
	rr := doJSON(t, h, "POST", "/api/v1/projects", ProjectInput{Name: "Identity"})
	if rr.Code != http.StatusCreated {
		t.Fatalf("project: %d %s", rr.Code, rr.Body.String())
	}
	var proj Project
	_ = json.NewDecoder(rr.Body).Decode(&proj)

	rr = doJSON(t, h, "POST", "/api/v1/nodes", NodeInput{Name: "gw-1", URL: "http://127.0.0.1:18080", Deployment: DeploymentLocal})
	if rr.Code != http.StatusCreated {
		t.Fatalf("node: %d %s", rr.Code, rr.Body.String())
	}
	var node Node
	_ = json.NewDecoder(rr.Body).Decode(&node)

	rr = doJSON(t, h, "POST", "/api/v1/policies", PolicyInput{
		Name: "IAM Policy", AllowedOperations: []string{"read", "write"}, AllowedResources: []string{"corp"},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("policy: %d %s", rr.Code, rr.Body.String())
	}
	var pol Policy
	_ = json.NewDecoder(rr.Body).Decode(&pol)

	dep := DeploymentLocal
	rr = doJSON(t, h, "POST", "/api/v1/agents", AgentInput{
		ProjectID: proj.ID, Name: "IAM Agent", AgentID: "iam-agent", Task: "Resolve access tickets",
		Framework: FrameworkMCP, Enforcement: EnforcementGateway, Deployment: &dep,
		NodeID: &node.ID, PolicyID: &pol.ID, Model: "gpt-4o-mini", PromptSHA: "p1", ToolsSHA: "t1",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("agent: %d %s", rr.Code, rr.Body.String())
	}
	var agent Agent
	_ = json.NewDecoder(rr.Body).Decode(&agent)

	// Declare Tenure categories.
	rr = doJSON(t, h, "PUT", "/api/v1/agents/"+agent.ID+"/categories", CategoriesInput{
		Alpha: 0.05, RiskHoldThreshold: 0.75,
		Categories: []CategoryConfig{
			{Category: "standard_renewal", Eps: 0.10, AuditRate: 0.10, Tools: []string{"renew_access"}},
			{Category: "privileged_admin", Eps: 0.02, Frozen: true, AuditRate: 0.20, Tools: []string{"grant_admin"}},
		},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("categories: %d %s", rr.Code, rr.Body.String())
	}
	var quals AgentQualifications
	_ = json.NewDecoder(rr.Body).Decode(&quals)
	if !strings.Contains(quals.VersionKey, "gpt-4o-mini") {
		t.Fatalf("unexpected version key: %s", quals.VersionKey)
	}

	// Human-corrected evidence must be rejected (422).
	rr = doJSON(t, h, "POST", "/api/v1/agents/"+agent.ID+"/evidence", EvidenceInput{
		ObservationID: "hc-1", Category: "standard_renewal", Stream: "observe", Failed: false, HumanCorrected: true,
	})
	if rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for human_corrected evidence, got %d: %s", rr.Code, rr.Body.String())
	}

	// Graduate standard_renewal via clean evidence.
	for i := 0; i < 80; i++ {
		rr = doJSON(t, h, "POST", "/api/v1/agents/"+agent.ID+"/evidence", EvidenceInput{
			ObservationID: fmt.Sprintf("clean-%d", i), Category: "standard_renewal", Stream: "observe", Failed: false,
		})
		if rr.Code != http.StatusOK {
			break // already graduated
		}
	}

	// Node policy YAML must carry the generated tenure block and parse cleanly into gateway.Config.
	rr = doJSON(t, h, "GET", "/api/v1/nodes/"+node.ID+"/policy", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("node policy: %d %s", rr.Code, rr.Body.String())
	}
	var f File
	_ = json.NewDecoder(rr.Body).Decode(&f)
	if !strings.Contains(f.Content, "tenure:") || !strings.Contains(f.Content, "standard_renewal") {
		t.Fatalf("node policy YAML missing tenure section:\n%s", f.Content)
	}
	tmp := t.TempDir() + "/policy.yaml"
	if err := writeTestFile(tmp, f.Content); err != nil {
		t.Fatal(err)
	}
	cfg, err := gateway.LoadConfig(tmp)
	if err != nil {
		t.Fatalf("gateway.LoadConfig rejected generated node policy: %v\n%s", err, f.Content)
	}
	ap := cfg.Agents["iam-agent"]
	if ap.Tenure == nil || len(ap.Tenure.Autonomous) != 1 || ap.Tenure.Autonomous[0] != "standard_renewal" ||
		len(ap.Tenure.Frozen) != 1 || ap.Tenure.Frozen[0] != "privileged_admin" {
		t.Fatalf("parsed gateway tenure config wrong: %+v", ap.Tenure)
	}

	// Changing the agent's model resets its version key and qualifications.
	rr = doJSON(t, h, "PATCH", "/api/v1/agents/"+agent.ID, map[string]string{"model": "claude-haiku-5-5"})
	if rr.Code != http.StatusOK {
		t.Fatalf("patch agent: %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(t, h, "GET", "/api/v1/agents/"+agent.ID+"/qualifications", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("quals after bump: %d %s", rr.Code, rr.Body.String())
	}
	var quals2 AgentQualifications
	_ = json.NewDecoder(rr.Body).Decode(&quals2)
	if quals2.VersionKey == quals.VersionKey {
		t.Fatalf("version key did not change after model update: %s", quals2.VersionKey)
	}
	for _, q := range quals2.Categories {
		if q.Category == "standard_renewal" && (q.Tier != tenure.Supervised || q.N != 0) {
			t.Fatalf("standard_renewal did not reset on model update: %+v", q)
		}
	}

	// Approval delivery tracking: offline node records delivery_status=failed;
	// redeliver after node comes online transitions durably to delivered.
	rr = doJSON(t, h, "POST", "/api/v1/approvals", ApprovalInput{
		AgentID: "iam-agent", DecisionID: "dec-deliv-1", ToolName: "grant_admin",
		Category: "privileged_admin", ArgsSHA256: "abc123", TaskID: "t-deliv-1",
		Reasoning: "frozen category",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create approval: %d %s", rr.Code, rr.Body.String())
	}
	var apItem Approval
	_ = json.NewDecoder(rr.Body).Decode(&apItem)

	// Node URL points to closed port -> resolve succeeds but tracks delivery failure explicitly.
	rr = doJSON(t, h, "POST", "/api/v1/approvals/"+apItem.ID+"/resolve", ApprovalResolveInput{
		Decision: "approve", Reviewer: "sec-lead", Note: "verified",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("resolve approval: %d %s", rr.Code, rr.Body.String())
	}
	var resolved Approval
	_ = json.NewDecoder(rr.Body).Decode(&resolved)
	if resolved.DeliveryStatus != "failed" || resolved.DeliveryAttempts != 1 || resolved.DeliveryError == "" {
		t.Fatalf("expected failed delivery tracking, got %+v", resolved)
	}

	// Start a mock gateway receiving POST /v1/approvals, update node URL, and redeliver.
	gwMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/approvals" {
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"approval_id":"ok"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer gwMock.Close()

	rr = doJSON(t, h, "PATCH", "/api/v1/nodes/"+node.ID, map[string]string{"url": gwMock.URL})
	if rr.Code != http.StatusOK {
		t.Fatalf("patch node url: %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(t, h, "POST", "/api/v1/approvals/"+apItem.ID+"/redeliver", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("redeliver: %d %s", rr.Code, rr.Body.String())
	}
	var redelivered Approval
	_ = json.NewDecoder(rr.Body).Decode(&redelivered)
	if redelivered.DeliveryStatus != "delivered" || redelivered.DeliveryAttempts != 2 || redelivered.DeliveredAt == nil {
		t.Fatalf("expected delivered approval after retry, got %+v", redelivered)
	}
}

func writeTestFile(path, content string) error {
	return os.WriteFile(path, []byte(content), 0o600)
}
