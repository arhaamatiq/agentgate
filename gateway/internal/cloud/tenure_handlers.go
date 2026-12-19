package cloud

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/arhaamatiq/agentgate/gateway/internal/tenure"
)

// ------------------------------------------------------------------ tenure

func (s *Server) agentVersionKey(ctx context.Context, a Agent) (string, error) {
	var pol *Policy
	if a.PolicyID != nil {
		p, err := s.store.Policy(ctx, *a.PolicyID)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return "", err
		}
		if err == nil {
			pol = &p
		}
	}
	return VersionKeyFor(a, pol), nil
}

func (s *Server) putAgentCategories(r *http.Request) (int, any, error) {
	ctx := r.Context()
	a, err := s.store.Agent(ctx, r.PathValue("id"))
	if err != nil {
		return 0, nil, named(err, "agent")
	}
	var in CategoriesInput
	if err := decode(r, &in); err != nil {
		return 0, nil, err
	}
	if err := invalid(in.normalize()); err != nil {
		return 0, nil, err
	}
	if err := s.store.SetAgentCategories(ctx, a.ID, in.Alpha, in.RiskHoldThreshold, in.Categories); err != nil {
		return 0, nil, named(err, "agent")
	}
	return s.agentQualificationsResponse(ctx, a)
}

func (s *Server) getAgentQualifications(r *http.Request) (int, any, error) {
	ctx := r.Context()
	a, err := s.store.Agent(ctx, r.PathValue("id"))
	if err != nil {
		return 0, nil, named(err, "agent")
	}
	return s.agentQualificationsResponse(ctx, a)
}

func (s *Server) agentQualificationsResponse(ctx context.Context, a Agent) (int, any, error) {
	vk, err := s.agentVersionKey(ctx, a)
	if err != nil {
		return 0, nil, err
	}
	alpha, riskHold, _, err := s.store.AgentCategories(ctx, a.ID)
	if err != nil {
		return 0, nil, named(err, "agent")
	}
	quals, err := s.store.Qualifications(ctx, a.ID, vk)
	if err != nil {
		return 0, nil, err
	}
	ev, err := s.store.Evidence(ctx, a.ID, vk, 50)
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, AgentQualifications{
		AgentID:           a.AgentID,
		VersionKey:        vk,
		Alpha:             alpha,
		RiskHoldThreshold: riskHold,
		Categories:        quals,
		RecentEvidence:    ev,
	}, nil
}

func (s *Server) postAgentEvidence(r *http.Request) (int, any, error) {
	ctx := r.Context()
	a, err := s.store.Agent(ctx, r.PathValue("id"))
	if err != nil {
		return 0, nil, named(err, "agent")
	}
	// Accept either a single EvidenceInput object or {"items": [...]}.
	var raw json.RawMessage
	if err := decode(r, &raw); err != nil {
		return 0, nil, err
	}
	var batch struct {
		Items []EvidenceInput `json:"items"`
	}
	var items []EvidenceInput
	if err := json.Unmarshal(raw, &batch); err == nil && batch.Items != nil {
		items = batch.Items
	} else {
		var single EvidenceInput
		if err := json.Unmarshal(raw, &single); err != nil {
			return 0, nil, badRequest("request body is not valid evidence JSON: " + err.Error())
		}
		items = []EvidenceInput{single}
	}
	if len(items) == 0 {
		return 0, nil, invalid(fieldErrors{"items": "at least one evidence observation is required"})
	}
	vk, err := s.agentVersionKey(ctx, a)
	if err != nil {
		return 0, nil, err
	}
	for i := range items {
		if err := invalid(items[i].normalize()); err != nil {
			return 0, nil, err
		}
		if items[i].VersionKey != "" && items[i].VersionKey != vk {
			return 0, nil, conflict("evidence version_key does not match the agent's active version")
		}
	}
	applied, skipped, quals, err := s.store.ApplyEvidence(ctx, a.ID, vk, items)
	if err != nil {
		switch {
		case errors.Is(err, ErrUnknownCategory):
			return 0, nil, invalid(fieldErrors{"category": "is not declared on this agent"})
		case errors.Is(err, ErrWrongStream):
			return 0, nil, conflict("evidence stream does not match the category's current tier")
		default:
			return 0, nil, named(err, "agent")
		}
	}
	return http.StatusOK, map[string]any{
		"version_key": vk,
		"applied":     applied,
		"skipped":     skipped,
		"categories":  quals,
	}, nil
}

// --------------------------------------------------------------- approvals

func (s *Server) listApprovals(r *http.Request) (int, any, error) {
	q := r.URL.Query()
	status := q.Get("status")
	if status != "" && status != "pending" && status != "approved" && status != "rejected" {
		return 0, nil, badRequest("status must be pending, approved or rejected")
	}
	items, err := s.store.Approvals(r.Context(), status, q.Get("agent_id"))
	return http.StatusOK, map[string]any{"approvals": items}, err
}

func (s *Server) postApproval(r *http.Request) (int, any, error) {
	var in ApprovalInput
	if err := decode(r, &in); err != nil {
		return 0, nil, err
	}
	if err := invalid(in.normalize()); err != nil {
		return 0, nil, err
	}
	a := Approval{
		ID:             newID(),
		AgentID:        in.AgentID,
		DecisionID:     in.DecisionID,
		ToolName:       in.ToolName,
		Category:       in.Category,
		ArgsSHA256:     in.ArgsSHA256,
		Arguments:      in.Arguments,
		TaskID:         in.TaskID,
		Reasoning:      in.Reasoning,
		RiskScore:      in.RiskScore,
		Status:         "pending",
		DeliveryStatus: "not_applicable",
		CreatedAt:      now(),
	}
	return http.StatusCreated, a, s.store.CreateApproval(r.Context(), a)
}

func (s *Server) resolveApproval(r *http.Request) (int, any, error) {
	ctx := r.Context()
	var in ApprovalResolveInput
	if err := decode(r, &in); err != nil {
		return 0, nil, err
	}
	if err := invalid(in.normalize()); err != nil {
		return 0, nil, err
	}
	status := "rejected"
	if in.Decision == "approve" {
		status = "approved"
	}
	resolved, err := s.store.ResolveApproval(ctx, r.PathValue("id"), status, in.Reviewer, in.Note, now())
	if err != nil {
		if errors.Is(err, ErrAlreadyResolved) {
			return 0, nil, conflict("this approval has already been resolved")
		}
		return 0, nil, named(err, "approval")
	}
	if status == "approved" {
		resolved = s.deliverApprovalToNode(ctx, resolved)
	}
	return http.StatusOK, resolved, nil
}

func (s *Server) redeliverApproval(r *http.Request) (int, any, error) {
	ctx := r.Context()
	ap, err := s.store.Approval(ctx, r.PathValue("id"))
	if err != nil {
		return 0, nil, named(err, "approval")
	}
	if ap.Status != "approved" {
		return 0, nil, conflict("only approved items can be redelivered to a gateway node")
	}
	if ap.DeliveryStatus == "delivered" {
		return http.StatusOK, ap, nil
	}
	updated := s.deliverApprovalToNode(ctx, ap)
	return http.StatusOK, updated, nil
}

// deliverApprovalToNode forwards an approved single-use token to the agent's
// assigned gateway node, checks explicit HTTP acceptance (200/201), and
// durably records delivery_status, delivery_attempts, delivery_error and
// delivered_at so operators can detect and recover failed deliveries.
func (s *Server) deliverApprovalToNode(ctx context.Context, ap Approval) Approval {
	agents, err := s.store.Agents(ctx, "")
	if err != nil {
		if updated, uerr := s.store.UpdateApprovalDelivery(ctx, ap.ID, "failed", "lookup agents: "+err.Error(), ap.DeliveryAttempts+1, nil); uerr == nil {
			return updated
		}
		return ap
	}
	var nodeID *string
	for _, a := range agents {
		if a.AgentID == ap.AgentID {
			nodeID = a.NodeID
			break
		}
	}
	if nodeID == nil {
		if updated, uerr := s.store.UpdateApprovalDelivery(ctx, ap.ID, "not_applicable", "", ap.DeliveryAttempts, nil); uerr == nil {
			return updated
		}
		return ap
	}
	attempts := ap.DeliveryAttempts + 1
	n, err := s.store.Node(ctx, *nodeID)
	if err != nil {
		if updated, uerr := s.store.UpdateApprovalDelivery(ctx, ap.ID, "failed", "node lookup: "+err.Error(), attempts, nil); uerr == nil {
			return updated
		}
		return ap
	}
	payload, _ := json.Marshal(map[string]any{
		"approval_id": ap.ID,
		"agent_id":    ap.AgentID,
		"tool_name":   ap.ToolName,
		"args_sha256": ap.ArgsSHA256,
		"reviewer":    ap.Reviewer,
		"note":        ap.Note,
	})
	pctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(pctx, http.MethodPost, n.URL+"/v1/approvals", bytes.NewReader(payload))
	if err != nil {
		if updated, uerr := s.store.UpdateApprovalDelivery(ctx, ap.ID, "failed", "build request: "+err.Error(), attempts, nil); uerr == nil {
			return updated
		}
		return ap
	}
	req.Header.Set("Content-Type", "application/json")
	if n.Token != "" {
		req.Header.Set("Authorization", "Bearer "+n.Token)
	}
	resp, err := s.nodes.Do(req)
	if err != nil {
		if updated, uerr := s.store.UpdateApprovalDelivery(ctx, ap.ID, "failed", err.Error(), attempts, nil); uerr == nil {
			return updated
		}
		return ap
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		msg := fmt.Sprintf("gateway returned HTTP %d", resp.StatusCode)
		if updated, uerr := s.store.UpdateApprovalDelivery(ctx, ap.ID, "failed", msg, attempts, nil); uerr == nil {
			return updated
		}
		return ap
	}
	ts := now()
	if updated, uerr := s.store.UpdateApprovalDelivery(ctx, ap.ID, "delivered", "", attempts, &ts); uerr == nil {
		return updated
	}
	return ap
}

// --------------------------------------------------------------- task runs

func (s *Server) listTaskRuns(r *http.Request) (int, any, error) {
	q := r.URL.Query()
	limit := 200
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return 0, nil, badRequest("limit must be a positive integer")
		}
		limit = min(n, 1000)
	}
	runs, err := s.store.TaskRuns(r.Context(), q.Get("agent_id"), q.Get("category"), q.Get("status"), limit)
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, map[string]any{
		"runs":    runs,
		"summary": summarizeRuns(runs),
	}, nil
}

func (s *Server) getTaskRun(r *http.Request) (int, any, error) {
	run, err := s.store.TaskRun(r.Context(), r.PathValue("id"))
	return http.StatusOK, run, named(err, "task run")
}

func (s *Server) postTaskRun(r *http.Request) (int, any, error) {
	var in TaskRunInput
	if err := decode(r, &in); err != nil {
		return 0, nil, err
	}
	if err := invalid(in.normalize()); err != nil {
		return 0, nil, err
	}
	ts := now()
	run := TaskRun{
		ID:                newID(),
		AgentID:           in.AgentID,
		ContractID:        in.ContractID,
		Category:          in.Category,
		Title:             in.Title,
		Status:            in.Status,
		OutcomeVerified:   in.OutcomeVerified,
		UnintendedChanges: in.UnintendedChanges,
		HumanReviews:      in.HumanReviews,
		Autonomous:        in.Autonomous,
		Authority:         in.Authority,
		Changes:           in.Changes,
		Verification:      in.Verification,
		Steps:             in.Steps,
		CreatedAt:         ts,
		UpdatedAt:         ts,
	}
	return http.StatusCreated, run, s.store.CreateTaskRun(r.Context(), run)
}

// buildTenureEntry assembles the gateway policy YAML tenure block for one agent.
func (s *Server) buildTenureEntry(ctx context.Context, a Agent, p *Policy) *tenurePolicyBlock {
	_, riskHold, cats, err := s.store.AgentCategories(ctx, a.ID)
	if err != nil || len(cats) == 0 {
		return nil
	}
	vk := VersionKeyFor(a, p)
	quals, err := s.store.Qualifications(ctx, a.ID, vk)
	if err != nil || len(quals) == 0 {
		return nil
	}
	blk := &tenurePolicyBlock{
		VersionKey:        vk,
		RiskHoldThreshold: riskHold,
		ToolCategories:    map[string]string{},
	}
	var maxAudit float64
	for _, q := range quals {
		if q.AuditRate > maxAudit {
			maxAudit = q.AuditRate
		}
		for _, tool := range q.Tools {
			blk.ToolCategories[tool] = q.Category
		}
		switch q.Tier {
		case tenure.Autonomous:
			blk.Autonomous = append(blk.Autonomous, q.Category)
		case tenure.Frozen:
			blk.Frozen = append(blk.Frozen, q.Category)
		default:
			blk.Supervised = append(blk.Supervised, q.Category)
		}
	}
	blk.AuditRate = maxAudit
	if len(blk.ToolCategories) == 0 {
		blk.ToolCategories = nil
	}
	return blk
}
