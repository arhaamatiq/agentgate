package cloud

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"time"

	"github.com/arhaamatiq/agentgate/gateway/internal/tenure"
)

func cloneCategory(c CategoryConfig) CategoryConfig {
	c.Tools = list(slices.Clone(c.Tools))
	return c
}

func cloneQual(q Qualification) Qualification {
	q.Tools = list(slices.Clone(q.Tools))
	q.History = slices.Clone(q.History)
	if q.History == nil {
		q.History = []TransitionRecord{}
	}
	q.computeMetrics()
	return q
}

func (s *MemoryStore) AgentCategories(_ context.Context, agentRef string) (float64, float64, []CategoryConfig, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.agents[agentRef]; !ok {
		return 0, 0, nil, ErrNotFound
	}
	meta, ok := s.tenureMeta[agentRef]
	if !ok || meta.alpha == 0 {
		meta.alpha = 0.05
	}
	cats := s.categories[agentRef]
	out := make([]CategoryConfig, len(cats))
	for i, c := range cats {
		out[i] = cloneCategory(c)
	}
	return meta.alpha, meta.riskHold, out, nil
}

func (s *MemoryStore) SetAgentCategories(_ context.Context, agentRef string, alpha float64, riskHold float64, cats []CategoryConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.agents[agentRef]; !ok {
		return ErrNotFound
	}
	s.tenureMeta[agentRef] = agentTenureMeta{alpha: alpha, riskHold: riskHold}
	cp := make([]CategoryConfig, len(cats))
	for i, c := range cats {
		cp[i] = cloneCategory(c)
	}
	slices.SortFunc(cp, func(a, b CategoryConfig) int {
		if a.Category < b.Category {
			return -1
		}
		if a.Category > b.Category {
			return 1
		}
		return 0
	})
	s.categories[agentRef] = cp
	return nil
}

func (s *MemoryStore) qualForLocked(agentRef, versionKey string, cat CategoryConfig, perCatAlpha float64) *Qualification {
	vk := agentRef + "|" + versionKey
	byCat, ok := s.quals[vk]
	if !ok {
		byCat = map[string]*Qualification{}
		s.quals[vk] = byCat
	}
	q, exists := byCat[cat.Category]
	if !exists || math.Abs(q.Eps-cat.Eps) > 1e-12 || math.Abs(q.Alpha-perCatAlpha) > 1e-12 {
		tier := tenure.Supervised
		if cat.Frozen {
			tier = tenure.Frozen
		}
		q = &Qualification{
			Category:  cat.Category,
			Eps:       cat.Eps,
			Alpha:     perCatAlpha,
			Frozen:    cat.Frozen,
			AuditRate: cat.AuditRate,
			Tools:     list(slices.Clone(cat.Tools)),
			Tier:      tier,
			History:   []TransitionRecord{},
			UpdatedAt: now(),
		}
		byCat[cat.Category] = q
	} else {
		q.Frozen = cat.Frozen
		q.AuditRate = cat.AuditRate
		q.Tools = list(slices.Clone(cat.Tools))
		if cat.Frozen {
			q.Tier = tenure.Frozen
		} else if q.Tier == tenure.Frozen {
			q.Tier = tenure.Supervised
		}
	}
	q.computeMetrics()
	return q
}

func (s *MemoryStore) Qualifications(_ context.Context, agentRef, versionKey string) ([]Qualification, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.agents[agentRef]; !ok {
		return nil, ErrNotFound
	}
	cats := s.categories[agentRef]
	if len(cats) == 0 {
		return []Qualification{}, nil
	}
	meta := s.tenureMeta[agentRef]
	if meta.alpha == 0 {
		meta.alpha = 0.05
	}
	perCatAlpha := meta.alpha / float64(len(cats))
	out := make([]Qualification, len(cats))
	for i, c := range cats {
		out[i] = cloneQual(*s.qualForLocked(agentRef, versionKey, c, perCatAlpha))
	}
	return out, nil
}

func (s *MemoryStore) Evidence(_ context.Context, agentRef, versionKey string, limit int) ([]EvidenceRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.agents[agentRef]; !ok {
		return nil, ErrNotFound
	}
	recs := s.evidence[agentRef+"|"+versionKey]
	if len(recs) == 0 {
		return []EvidenceRecord{}, nil
	}
	if limit <= 0 || limit > len(recs) {
		limit = len(recs)
	}
	out := make([]EvidenceRecord, limit)
	for i := 0; i < limit; i++ {
		out[i] = recs[len(recs)-1-i]
	}
	return out, nil
}

func (s *MemoryStore) ApplyEvidence(_ context.Context, agentRef, versionKey string, items []EvidenceInput) (int, int, []Qualification, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.agents[agentRef]; !ok {
		return 0, 0, nil, ErrNotFound
	}
	cats := s.categories[agentRef]
	catByName := map[string]CategoryConfig{}
	for _, c := range cats {
		catByName[c.Category] = c
	}
	meta := s.tenureMeta[agentRef]
	if meta.alpha == 0 {
		meta.alpha = 0.05
	}
	var perCatAlpha float64
	if len(cats) > 0 {
		perCatAlpha = meta.alpha / float64(len(cats))
	}

	// Copy working states so any error rolls back the entire batch.
	working := map[string]*Qualification{}
	for _, c := range cats {
		q := cloneQual(*s.qualForLocked(agentRef, versionKey, c, perCatAlpha))
		working[c.Category] = &q
	}
	var newRecs []EvidenceRecord
	newSeen := map[string]bool{}
	applied, skipped := 0, 0
	ts := now()

	for _, item := range items {
		if _, ok := catByName[item.Category]; !ok {
			return 0, 0, nil, ErrUnknownCategory
		}
		obsKey := agentRef + "|" + versionKey + "|" + item.Category + "|" + item.ObservationID
		if s.seenObs[obsKey] || newSeen[obsKey] {
			skipped++
			continue
		}
		q := working[item.Category]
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
		prevTier := st.Tier
		var err error
		if item.Stream == "observe" {
			_, err = st.Observe(item.Failed)
		} else {
			_, err = st.Audit(item.Failed)
		}
		if err != nil {
			if errors.Is(err, tenure.ErrNotSupervised) || errors.Is(err, tenure.ErrNotAutonomous) {
				return 0, 0, nil, ErrWrongStream
			}
			return 0, 0, nil, err
		}
		if prevTier != tenure.Autonomous && st.Tier == tenure.Autonomous {
			q.History = append(q.History, TransitionRecord{Event: "promoted", N: st.N, K: st.K, At: ts})
		} else if prevTier == tenure.Autonomous && st.Tier == tenure.Supervised {
			q.History = append(q.History, TransitionRecord{Event: "revoked", N: st.AuditN, K: st.AuditK, At: ts})
		}
		q.Tier, q.Cycle, q.N, q.K, q.AuditN, q.AuditK = st.Tier, st.Cycle, st.N, st.K, st.AuditN, st.AuditK
		q.UpdatedAt = ts
		q.computeMetrics()

		newSeen[obsKey] = true
		newRecs = append(newRecs, EvidenceRecord{
			ID:            newID(),
			VersionKey:    versionKey,
			Category:      item.Category,
			ObservationID: item.ObservationID,
			Stream:        item.Stream,
			Failed:        item.Failed,
			Source:        item.Source,
			Note:          item.Note,
			RecordedAt:    ts,
		})
		applied++
	}

	vk := agentRef + "|" + versionKey
	if s.quals[vk] == nil {
		s.quals[vk] = map[string]*Qualification{}
	}
	for name, q := range working {
		cp := cloneQual(*q)
		s.quals[vk][name] = &cp
	}
	for k := range newSeen {
		s.seenObs[k] = true
	}
	s.evidence[vk] = append(s.evidence[vk], newRecs...)

	out := make([]Qualification, len(cats))
	for i, c := range cats {
		out[i] = cloneQual(*s.quals[vk][c.Category])
	}
	return applied, skipped, out, nil
}

// --------------------------------------------------------------- approvals

func cloneApproval(a Approval) Approval {
	if a.RiskScore != nil {
		v := *a.RiskScore
		a.RiskScore = &v
	}
	if a.ResolvedAt != nil {
		t := *a.ResolvedAt
		a.ResolvedAt = &t
	}
	if a.DeliveredAt != nil {
		t := *a.DeliveredAt
		a.DeliveredAt = &t
	}
	if a.Arguments != nil {
		a.Arguments = slices.Clone(a.Arguments)
	}
	return a
}

func (s *MemoryStore) Approvals(_ context.Context, status, agentID string) ([]Approval, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	all := sorted(s.approvals, func(a Approval) time.Time { return a.CreatedAt }, func(a Approval) string { return a.ID })
	slices.Reverse(all)
	out := []Approval{}
	for _, a := range all {
		if (status != "" && a.Status != status) || (agentID != "" && a.AgentID != agentID) {
			continue
		}
		out = append(out, cloneApproval(a))
	}
	return out, nil
}

func (s *MemoryStore) Approval(_ context.Context, id string) (Approval, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.approvals[id]
	if !ok {
		return Approval{}, ErrNotFound
	}
	return cloneApproval(a), nil
}

func (s *MemoryStore) CreateApproval(_ context.Context, a Approval) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.approvals[a.ID] = cloneApproval(a)
	return nil
}

func (s *MemoryStore) ResolveApproval(_ context.Context, id, status, reviewer, note string, resolvedAt time.Time) (Approval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.approvals[id]
	if !ok {
		return Approval{}, ErrNotFound
	}
	if cur.Status != "pending" {
		return Approval{}, ErrAlreadyResolved
	}
	cur.Status = status
	cur.Reviewer = reviewer
	cur.Note = note
	cur.ResolvedAt = &resolvedAt
	if status == "approved" {
		cur.DeliveryStatus = "pending"
	} else {
		cur.DeliveryStatus = "not_applicable"
	}
	s.approvals[id] = cur
	return cloneApproval(cur), nil
}

func (s *MemoryStore) UpdateApprovalDelivery(_ context.Context, id, deliveryStatus, deliveryError string, attempts int, deliveredAt *time.Time) (Approval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.approvals[id]
	if !ok {
		return Approval{}, ErrNotFound
	}
	cur.DeliveryStatus = deliveryStatus
	cur.DeliveryError = deliveryError
	cur.DeliveryAttempts = attempts
	cur.DeliveredAt = deliveredAt
	s.approvals[id] = cur
	return cloneApproval(cur), nil
}

// --------------------------------------------------------------- task runs

func cloneTaskRun(r TaskRun) TaskRun {
	r.Authority = slices.Clone(defaultJSON(r.Authority, "{}"))
	r.Changes = slices.Clone(defaultJSON(r.Changes, "[]"))
	r.Verification = slices.Clone(defaultJSON(r.Verification, "{}"))
	r.Steps = slices.Clone(defaultJSON(r.Steps, "[]"))
	return r
}

func (s *MemoryStore) TaskRuns(_ context.Context, agentID, category, status string, limit int) ([]TaskRun, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	all := sorted(s.runs, func(r TaskRun) time.Time { return r.CreatedAt }, func(r TaskRun) string { return r.ID })
	slices.Reverse(all)
	out := []TaskRun{}
	for _, r := range all {
		if (agentID != "" && r.AgentID != agentID) ||
			(category != "" && r.Category != category) ||
			(status != "" && r.Status != status) {
			continue
		}
		out = append(out, cloneTaskRun(r))
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (s *MemoryStore) TaskRun(_ context.Context, id string) (TaskRun, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.runs[id]
	if !ok {
		return TaskRun{}, ErrNotFound
	}
	return cloneTaskRun(r), nil
}

func (s *MemoryStore) CreateTaskRun(_ context.Context, run TaskRun) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.runs[run.ID] = cloneTaskRun(run)
	return nil
}

// Ensure json import is used for raw cloning consistency.
var _ = json.Valid
