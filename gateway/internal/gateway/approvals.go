package gateway

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/arhaamatiq/agentgate/gateway/internal/state"
)

// Approval authorizes a single held tool call whose agent, tool name and
// canonical argument hash match exactly. It is persisted in the gateway's
// shared state.Store (atomic single-use across replicas in Redis, or atomic
// file-backed/in-memory store in single-node deployments).
type Approval = state.ApprovalRecord

// GrantApproval registers a single-use approval on the gateway idempotently.
// Returns (approval, created, err); ErrApprovalConflict if approval_id already
// exists for a different (agent_id, tool_name, args_sha256) binding.
func (g *Gateway) GrantApproval(a Approval) Approval {
	rec, _, _ := g.GrantApprovalContext(context.Background(), a)
	return rec
}

func (g *Gateway) GrantApprovalContext(ctx context.Context, a Approval) (Approval, bool, error) {
	if a.ID == "" {
		id, _ := uuid.NewV7()
		a.ID = id.String()
	}
	if a.ExpiresAt.IsZero() {
		a.ExpiresAt = time.Now().UTC().Add(15 * time.Minute)
	}
	a.Used = false
	return g.store.GrantApproval(ctx, a)
}

type grantApprovalRequest struct {
	ApprovalID string `json:"approval_id,omitempty"`
	AgentID    string `json:"agent_id"`
	ToolName   string `json:"tool_name"`
	ArgsSHA256 string `json:"args_sha256"`
	Reviewer   string `json:"reviewer"`
	Note       string `json:"note,omitempty"`
	TTLSeconds int    `json:"ttl_seconds,omitempty"`
}

func (g *Gateway) handleGrantApproval(w http.ResponseWriter, r *http.Request) {
	var req grantApprovalRequest
	if err := decodeLimited(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	req.ApprovalID = strings.TrimSpace(req.ApprovalID)
	req.AgentID = strings.TrimSpace(req.AgentID)
	req.ToolName = strings.TrimSpace(req.ToolName)
	req.ArgsSHA256 = strings.TrimSpace(req.ArgsSHA256)
	req.Reviewer = strings.TrimSpace(req.Reviewer)
	if req.AgentID == "" || req.ToolName == "" || req.ArgsSHA256 == "" || req.Reviewer == "" {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{
			"error": "agent_id, tool_name, args_sha256 and reviewer are required",
		})
		return
	}
	ttl := 15 * time.Minute
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	granted, created, err := g.GrantApprovalContext(r.Context(), Approval{
		ID:         req.ApprovalID,
		AgentID:    req.AgentID,
		ToolName:   req.ToolName,
		ArgsSHA256: req.ArgsSHA256,
		Reviewer:   req.Reviewer,
		Note:       req.Note,
		ExpiresAt:  time.Now().UTC().Add(ttl),
	})
	if err != nil {
		if errors.Is(err, state.ErrApprovalConflict) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
		return
	}
	code := http.StatusOK
	if created {
		code = http.StatusCreated
	}
	writeJSON(w, code, granted)
}

func (g *Gateway) handleGetApproval(w http.ResponseWriter, r *http.Request) {
	a, ok, err := g.store.GetApproval(r.Context(), r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
		return
	}
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "approval not found"})
		return
	}
	writeJSON(w, http.StatusOK, a)
}
