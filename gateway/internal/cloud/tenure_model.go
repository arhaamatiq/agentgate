package cloud

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"strings"
	"time"

	"github.com/arhaamatiq/agentgate/gateway/internal/tenure"
)

var (
	ErrUnknownCategory = errors.New("unknown category")
	ErrWrongStream     = errors.New("evidence stream does not match category tier")
	ErrVersionMismatch = errors.New("version key does not match agent's current version")
	ErrAlreadyResolved = errors.New("approval has already been resolved")
)

var categoryPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,62}$`)

// PolicySHA hashes the effective enforcement fields of a policy so any edit
// produces a new version key and resets Tenure qualifications.
func PolicySHA(p *Policy) string {
	if p == nil {
		return "none"
	}
	b, _ := json.Marshal(struct {
		AllowedOperations []string `json:"allowed_operations"`
		AllowedResources  []string `json:"allowed_resources"`
		DenyOperations    []string `json:"deny_operations"`
		MaxRate           int      `json:"max_rate"`
	}{
		AllowedOperations: list(p.AllowedOperations),
		AllowedResources:  list(p.AllowedResources),
		DenyOperations:    list(p.DenyOperations),
		MaxRate:           p.MaxRate,
	})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// VersionKeyFor derives the active Tenure version key for an agent and its policy.
func VersionKeyFor(a Agent, p *Policy) string {
	model := a.Model
	if model == "" {
		model = "unset"
	}
	prompt := a.PromptSHA
	if prompt == "" {
		prompt = "unset"
	}
	tools := a.ToolsSHA
	if tools == "" {
		tools = "unset"
	}
	return tenure.VersionKey(a.AgentID, model, prompt, tools, PolicySHA(p))
}

// CategoryConfig declares one Tenure action category on an agent.
type CategoryConfig struct {
	Category  string   `json:"category"`
	Eps       float64  `json:"eps"`
	Frozen    bool     `json:"frozen"`
	AuditRate float64  `json:"audit_rate"`
	Tools     []string `json:"tools"`
}

type CategoriesInput struct {
	Alpha             float64          `json:"alpha"`
	RiskHoldThreshold float64          `json:"risk_hold_threshold"`
	Categories        []CategoryConfig `json:"categories"`
}

func (in *CategoriesInput) normalize() fieldErrors {
	f := fieldErrors{}
	if in.Alpha == 0 {
		in.Alpha = 0.05
	}
	if in.Alpha <= 0 || in.Alpha >= 1 || math.IsNaN(in.Alpha) {
		f.add("alpha", "must be strictly between 0 and 1")
	}
	if in.RiskHoldThreshold < 0 || in.RiskHoldThreshold > 1 || math.IsNaN(in.RiskHoldThreshold) {
		f.add("risk_hold_threshold", "must be between 0 and 1")
	}
	seen := map[string]bool{}
	for i := range in.Categories {
		c := &in.Categories[i]
		c.Category = strings.TrimSpace(c.Category)
		c.Tools = cleanList(c.Tools)
		if !categoryPattern.MatchString(c.Category) {
			f.add("categories", "category names must be lowercase letters, digits, hyphens, dots or underscores")
		}
		if seen[c.Category] {
			f.add("categories", "duplicate category "+c.Category)
		}
		seen[c.Category] = true
		if c.Eps <= 0 || c.Eps >= 0.5 || math.IsNaN(c.Eps) {
			f.add("categories", "eps must be strictly between 0 and 0.5")
		}
		if c.AuditRate == 0 {
			c.AuditRate = 0.1
		}
		if c.AuditRate < 0 || c.AuditRate > 1 || math.IsNaN(c.AuditRate) {
			f.add("categories", "audit_rate must be between 0 and 1")
		}
		f.list("tools", c.Tools)
	}
	return f
}

type TransitionRecord struct {
	Event string    `json:"event"` // promoted | revoked
	N     int       `json:"n"`
	K     int       `json:"k"`
	At    time.Time `json:"at"`
}

type Qualification struct {
	Category            string             `json:"category"`
	Eps                 float64            `json:"eps"`
	Alpha               float64            `json:"alpha"`
	Frozen              bool               `json:"frozen"`
	AuditRate           float64            `json:"audit_rate"`
	Tools               []string           `json:"tools"`
	Tier                tenure.Tier        `json:"tier"`
	Cycle               int                `json:"cycle"`
	N                   int                `json:"n"`
	K                   int                `json:"k"`
	AuditN              int                `json:"audit_n"`
	AuditK              int                `json:"audit_k"`
	PromotionLogE       float64            `json:"promotion_log_e"`
	PromotionThreshold  float64            `json:"promotion_threshold"`
	RevocationLogE      float64            `json:"revocation_log_e"`
	RevocationThreshold float64            `json:"revocation_threshold"`
	History             []TransitionRecord `json:"history"`
	UpdatedAt           time.Time          `json:"updated_at"`
}

func (q *Qualification) computeMetrics() {
	st := tenure.State{
		Category: q.Category,
		Eps:      q.Eps,
		Alpha:    q.Alpha,
		Tier:     q.Tier,
		Cycle:    q.Cycle,
		N:        q.N,
		K:        q.K,
		AuditN:   q.AuditN,
		AuditK:   q.AuditK,
	}
	q.PromotionLogE = st.PromotionLogE()
	q.PromotionThreshold = st.PromotionThreshold()
	q.RevocationLogE = st.RevocationLogE()
	q.RevocationThreshold = st.RevocationThreshold()
	if q.History == nil {
		q.History = []TransitionRecord{}
	}
	if q.Tools == nil {
		q.Tools = []string{}
	}
}

type EvidenceInput struct {
	ObservationID  string `json:"observation_id"`
	Category       string `json:"category"`
	Stream         string `json:"stream"` // observe | audit
	Failed         bool   `json:"failed"`
	VersionKey     string `json:"version_key,omitempty"`
	Source         string `json:"source,omitempty"`
	Note           string `json:"note,omitempty"`
	HumanCorrected bool   `json:"human_corrected,omitempty"`
}

func (in *EvidenceInput) normalize() fieldErrors {
	in.ObservationID = strings.TrimSpace(in.ObservationID)
	in.Category = strings.TrimSpace(in.Category)
	in.Stream = strings.TrimSpace(in.Stream)
	in.Source = strings.TrimSpace(in.Source)
	in.Note = strings.TrimSpace(in.Note)
	f := fieldErrors{}
	if in.ObservationID == "" {
		f.add("observation_id", "is required")
	}
	if in.Category == "" {
		f.add("category", "is required")
	}
	if in.Stream != "observe" && in.Stream != "audit" {
		f.add("stream", "must be observe or audit")
	}
	if in.HumanCorrected {
		f.add("human_corrected", "human-corrected calls cannot enter Tenure evidence: they measure the reviewer, not the agent")
	}
	f.text("note", in.Note, maxDescription)
	return f
}

type EvidenceRecord struct {
	ID            string    `json:"id"`
	VersionKey    string    `json:"version_key"`
	Category      string    `json:"category"`
	ObservationID string    `json:"observation_id"`
	Stream        string    `json:"stream"`
	Failed        bool      `json:"failed"`
	Source        string    `json:"source"`
	Note          string    `json:"note"`
	RecordedAt    time.Time `json:"recorded_at"`
}

type AgentQualifications struct {
	AgentID           string           `json:"agent_id"`
	VersionKey        string           `json:"version_key"`
	Alpha             float64          `json:"alpha"`
	RiskHoldThreshold float64          `json:"risk_hold_threshold"`
	Categories        []Qualification  `json:"categories"`
	RecentEvidence    []EvidenceRecord `json:"recent_evidence"`
}

// Approval is a human review item for a held call.
type Approval struct {
	ID               string          `json:"id"`
	AgentID          string          `json:"agent_id"`
	DecisionID       string          `json:"decision_id"`
	ToolName         string          `json:"tool_name"`
	Category         string          `json:"category"`
	ArgsSHA256       string          `json:"args_sha256"`
	Arguments        json.RawMessage `json:"arguments,omitempty"`
	TaskID           string          `json:"task_id"`
	Reasoning        string          `json:"reasoning"`
	RiskScore        *float64        `json:"risk_score,omitempty"`
	Status           string          `json:"status"` // pending | approved | rejected
	Reviewer         string          `json:"reviewer"`
	Note             string          `json:"note"`
	DeliveryStatus   string          `json:"delivery_status"` // not_applicable | pending | delivered | failed
	DeliveryAttempts int             `json:"delivery_attempts"`
	DeliveryError    string          `json:"delivery_error,omitempty"`
	DeliveredAt      *time.Time      `json:"delivered_at,omitempty"`
	CreatedAt        time.Time       `json:"created_at"`
	ResolvedAt       *time.Time      `json:"resolved_at"`
}

type ApprovalInput struct {
	AgentID    string          `json:"agent_id"`
	DecisionID string          `json:"decision_id"`
	ToolName   string          `json:"tool_name"`
	Category   string          `json:"category"`
	ArgsSHA256 string          `json:"args_sha256"`
	Arguments  json.RawMessage `json:"arguments,omitempty"`
	TaskID     string          `json:"task_id"`
	Reasoning  string          `json:"reasoning"`
	RiskScore  *float64        `json:"risk_score,omitempty"`
}

func (in *ApprovalInput) normalize() fieldErrors {
	in.AgentID = strings.TrimSpace(in.AgentID)
	in.DecisionID = strings.TrimSpace(in.DecisionID)
	in.ToolName = strings.TrimSpace(in.ToolName)
	in.Category = strings.TrimSpace(in.Category)
	in.ArgsSHA256 = strings.TrimSpace(in.ArgsSHA256)
	in.TaskID = strings.TrimSpace(in.TaskID)
	in.Reasoning = strings.TrimSpace(in.Reasoning)
	f := fieldErrors{}
	if in.AgentID == "" {
		f.add("agent_id", "is required")
	}
	if in.ToolName == "" {
		f.add("tool_name", "is required")
	}
	if in.ArgsSHA256 == "" {
		f.add("args_sha256", "is required")
	}
	f.text("reasoning", in.Reasoning, maxDescription)
	return f
}

type ApprovalResolveInput struct {
	Decision string `json:"decision"` // approve | reject
	Reviewer string `json:"reviewer"`
	Note     string `json:"note"`
}

func (in *ApprovalResolveInput) normalize() fieldErrors {
	in.Decision = strings.TrimSpace(in.Decision)
	in.Reviewer = strings.TrimSpace(in.Reviewer)
	in.Note = strings.TrimSpace(in.Note)
	f := fieldErrors{}
	if in.Decision != "approve" && in.Decision != "reject" {
		f.add("decision", "must be approve or reject")
	}
	if in.Reviewer == "" {
		f.add("reviewer", "is required")
	}
	f.text("note", in.Note, maxDescription)
	return f
}

// TaskRun records a delegated workflow, its authority, its state diff and its
// independent outcome verification.
type TaskRun struct {
	ID                string          `json:"id"`
	AgentID           string          `json:"agent_id"`
	ContractID        string          `json:"contract_id"`
	Category          string          `json:"category"`
	Title             string          `json:"title"`
	Status            string          `json:"status"` // verified | failed | escalated | reconciled | pending
	OutcomeVerified   bool            `json:"outcome_verified"`
	UnintendedChanges int             `json:"unintended_changes"`
	HumanReviews      int             `json:"human_reviews"`
	Autonomous        bool            `json:"autonomous"`
	Authority         json.RawMessage `json:"authority"`
	Changes           json.RawMessage `json:"changes"`
	Verification      json.RawMessage `json:"verification"`
	Steps             json.RawMessage `json:"steps"`
	CreatedAt         time.Time       `json:"created_at"`
	UpdatedAt         time.Time       `json:"updated_at"`
}

type TaskRunInput struct {
	AgentID           string          `json:"agent_id"`
	ContractID        string          `json:"contract_id"`
	Category          string          `json:"category"`
	Title             string          `json:"title"`
	Status            string          `json:"status"`
	OutcomeVerified   bool            `json:"outcome_verified"`
	UnintendedChanges int             `json:"unintended_changes"`
	HumanReviews      int             `json:"human_reviews"`
	Autonomous        bool            `json:"autonomous"`
	Authority         json.RawMessage `json:"authority"`
	Changes           json.RawMessage `json:"changes"`
	Verification      json.RawMessage `json:"verification"`
	Steps             json.RawMessage `json:"steps"`
}

func defaultJSON(raw json.RawMessage, fallback string) json.RawMessage {
	if len(raw) == 0 || string(raw) == "null" {
		return json.RawMessage(fallback)
	}
	return raw
}

func (in *TaskRunInput) normalize() fieldErrors {
	in.AgentID = strings.TrimSpace(in.AgentID)
	in.ContractID = strings.TrimSpace(in.ContractID)
	in.Category = strings.TrimSpace(in.Category)
	in.Title = strings.TrimSpace(in.Title)
	in.Status = strings.TrimSpace(in.Status)
	f := fieldErrors{}
	if in.AgentID == "" {
		f.add("agent_id", "is required")
	}
	if in.Category == "" {
		f.add("category", "is required")
	}
	if in.Title == "" {
		f.add("title", "is required")
	}
	switch in.Status {
	case "verified", "failed", "escalated", "reconciled", "pending":
	default:
		f.add("status", "must be verified, failed, escalated, reconciled or pending")
	}
	if in.UnintendedChanges < 0 {
		f.add("unintended_changes", "must be 0 or more")
	}
	if in.HumanReviews < 0 {
		f.add("human_reviews", "must be 0 or more")
	}
	in.Authority = defaultJSON(in.Authority, "{}")
	in.Changes = defaultJSON(in.Changes, "[]")
	in.Verification = defaultJSON(in.Verification, "{}")
	in.Steps = defaultJSON(in.Steps, "[]")
	return f
}

type TaskRunsSummary struct {
	Total             int `json:"total"`
	Verified          int `json:"verified"`
	Autonomous        int `json:"autonomous"`
	HumanReviews      int `json:"human_reviews"`
	Unresolved        int `json:"unresolved"`
	UnintendedChanges int `json:"unintended_changes"`
}

func summarizeRuns(runs []TaskRun) TaskRunsSummary {
	var s TaskRunsSummary
	s.Total = len(runs)
	for _, r := range runs {
		if r.OutcomeVerified && (r.Status == "verified" || r.Status == "reconciled") {
			s.Verified++
		} else {
			s.Unresolved++
		}
		if r.Autonomous {
			s.Autonomous++
		}
		s.HumanReviews += r.HumanReviews
		s.UnintendedChanges += r.UnintendedChanges
	}
	return s
}
