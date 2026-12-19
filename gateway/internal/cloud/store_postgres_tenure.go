package cloud

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/arhaamatiq/agentgate/gateway/internal/tenure"
)

func (s *PostgresStore) AgentCategories(ctx context.Context, agentRef string) (float64, float64, []CategoryConfig, error) {
	var alpha, riskHold float64
	err := s.pool.QueryRow(ctx, `SELECT tenure_alpha, risk_hold_threshold FROM agents WHERE workspace_id = $1 AND id = $2`,
		s.workspace.ID, agentRef).Scan(&alpha, &riskHold)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, 0, nil, ErrNotFound
	}
	if err != nil {
		return 0, 0, nil, err
	}
	if alpha == 0 {
		alpha = 0.05
	}
	rows, err := s.pool.Query(ctx, `SELECT category, eps, frozen, audit_rate, tools
		FROM agent_categories WHERE workspace_id = $1 AND agent_ref = $2 ORDER BY category`,
		s.workspace.ID, agentRef)
	cats, err := many(rows, err, func(r pgx.Row) (CategoryConfig, error) {
		var c CategoryConfig
		err := r.Scan(&c.Category, &c.Eps, &c.Frozen, &c.AuditRate, &c.Tools)
		c.Tools = list(c.Tools)
		return c, err
	})
	return alpha, riskHold, cats, err
}

func (s *PostgresStore) SetAgentCategories(ctx context.Context, agentRef string, alpha float64, riskHold float64, cats []CategoryConfig) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	tag, err := tx.Exec(ctx, `UPDATE agents SET tenure_alpha = $3, risk_hold_threshold = $4, updated_at = $5
		WHERE workspace_id = $1 AND id = $2`, s.workspace.ID, agentRef, alpha, riskHold, now())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	if _, err := tx.Exec(ctx, `DELETE FROM agent_categories WHERE workspace_id = $1 AND agent_ref = $2`,
		s.workspace.ID, agentRef); err != nil {
		return err
	}
	ts := now()
	for _, c := range cats {
		if _, err := tx.Exec(ctx, `INSERT INTO agent_categories (workspace_id, agent_ref, category, eps, frozen, audit_rate, tools, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			s.workspace.ID, agentRef, c.Category, c.Eps, c.Frozen, c.AuditRate, list(c.Tools), ts, ts); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func loadQualsTx(ctx context.Context, tx pgx.Tx, wsID, agentRef, versionKey string, cats []CategoryConfig, alpha float64) ([]Qualification, error) {
	if len(cats) == 0 {
		return []Qualification{}, nil
	}
	perCatAlpha := alpha / float64(len(cats))
	rows, err := tx.Query(ctx, `SELECT category, eps, alpha, tier, cycle, n, k, audit_n, audit_k, history, updated_at
		FROM qualifications WHERE workspace_id = $1 AND agent_ref = $2 AND version_key = $3`,
		wsID, agentRef, versionKey)
	existing := map[string]Qualification{}
	listRows, err := many(rows, err, func(r pgx.Row) (Qualification, error) {
		var q Qualification
		var histRaw []byte
		var tierStr string
		err := r.Scan(&q.Category, &q.Eps, &q.Alpha, &tierStr, &q.Cycle, &q.N, &q.K, &q.AuditN, &q.AuditK, &histRaw, &q.UpdatedAt)
		q.Tier = tenure.Tier(tierStr)
		q.UpdatedAt = q.UpdatedAt.UTC()
		_ = json.Unmarshal(histRaw, &q.History)
		return q, err
	})
	if err != nil {
		return nil, err
	}
	for _, q := range listRows {
		existing[q.Category] = q
	}
	ts := now()
	out := make([]Qualification, len(cats))
	for i, c := range cats {
		q, ok := existing[c.Category]
		if !ok || math.Abs(q.Eps-c.Eps) > 1e-12 || math.Abs(q.Alpha-perCatAlpha) > 1e-12 {
			tier := tenure.Supervised
			if c.Frozen {
				tier = tenure.Frozen
			}
			q = Qualification{
				Category:  c.Category,
				Eps:       c.Eps,
				Alpha:     perCatAlpha,
				Frozen:    c.Frozen,
				AuditRate: c.AuditRate,
				Tools:     list(slices.Clone(c.Tools)),
				Tier:      tier,
				History:   []TransitionRecord{},
				UpdatedAt: ts,
			}
		} else {
			q.Frozen = c.Frozen
			q.AuditRate = c.AuditRate
			q.Tools = list(slices.Clone(c.Tools))
			if c.Frozen {
				q.Tier = tenure.Frozen
			} else if q.Tier == tenure.Frozen {
				q.Tier = tenure.Supervised
			}
		}
		q.computeMetrics()
		out[i] = q
	}
	return out, nil
}

func (s *PostgresStore) Qualifications(ctx context.Context, agentRef, versionKey string) ([]Qualification, error) {
	alpha, _, cats, err := s.AgentCategories(ctx, agentRef)
	if err != nil {
		return nil, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	return loadQualsTx(ctx, tx, s.workspace.ID, agentRef, versionKey, cats, alpha)
}

func (s *PostgresStore) Evidence(ctx context.Context, agentRef, versionKey string, limit int) ([]EvidenceRecord, error) {
	if _, err := s.Agent(ctx, agentRef); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `SELECT id, version_key, category, observation_id, stream, failed, source, note, recorded_at
		FROM evidence WHERE workspace_id = $1 AND agent_ref = $2 AND version_key = $3
		ORDER BY recorded_at DESC, id DESC LIMIT $4`,
		s.workspace.ID, agentRef, versionKey, limit)
	return many(rows, err, func(r pgx.Row) (EvidenceRecord, error) {
		var rec EvidenceRecord
		err := r.Scan(&rec.ID, &rec.VersionKey, &rec.Category, &rec.ObservationID, &rec.Stream, &rec.Failed, &rec.Source, &rec.Note, &rec.RecordedAt)
		rec.RecordedAt = rec.RecordedAt.UTC()
		return rec, err
	})
}

func (s *PostgresStore) ApplyEvidence(ctx context.Context, agentRef, versionKey string, items []EvidenceInput) (int, int, []Qualification, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, 0, nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var alpha float64
	err = tx.QueryRow(ctx, `SELECT tenure_alpha FROM agents WHERE workspace_id = $1 AND id = $2 FOR UPDATE`,
		s.workspace.ID, agentRef).Scan(&alpha)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, 0, nil, ErrNotFound
	}
	if err != nil {
		return 0, 0, nil, err
	}
	if alpha == 0 {
		alpha = 0.05
	}

	catRows, err := tx.Query(ctx, `SELECT category, eps, frozen, audit_rate, tools
		FROM agent_categories WHERE workspace_id = $1 AND agent_ref = $2 ORDER BY category`,
		s.workspace.ID, agentRef)
	cats, err := many(catRows, err, func(r pgx.Row) (CategoryConfig, error) {
		var c CategoryConfig
		err := r.Scan(&c.Category, &c.Eps, &c.Frozen, &c.AuditRate, &c.Tools)
		c.Tools = list(c.Tools)
		return c, err
	})
	if err != nil {
		return 0, 0, nil, err
	}
	quals, err := loadQualsTx(ctx, tx, s.workspace.ID, agentRef, versionKey, cats, alpha)
	if err != nil {
		return 0, 0, nil, err
	}
	byName := map[string]*Qualification{}
	for i := range quals {
		byName[quals[i].Category] = &quals[i]
	}

	applied, skipped := 0, 0
	ts := now()
	for _, item := range items {
		q, ok := byName[item.Category]
		if !ok {
			return 0, 0, nil, ErrUnknownCategory
		}
		tag, err := tx.Exec(ctx, `INSERT INTO evidence (id, workspace_id, agent_ref, version_key, category, observation_id, stream, failed, source, note, recorded_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
			ON CONFLICT (workspace_id, agent_ref, version_key, category, observation_id) DO NOTHING`,
			newID(), s.workspace.ID, agentRef, versionKey, item.Category, item.ObservationID,
			item.Stream, item.Failed, item.Source, item.Note, ts)
		if err != nil {
			return 0, 0, nil, err
		}
		if tag.RowsAffected() == 0 {
			skipped++
			continue
		}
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
		applied++
	}

	for i := range quals {
		q := quals[i]
		histBytes, _ := json.Marshal(q.History)
		_, err := tx.Exec(ctx, `INSERT INTO qualifications (workspace_id, agent_ref, version_key, category, eps, alpha, tier, cycle, n, k, audit_n, audit_k, history, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
			ON CONFLICT (workspace_id, agent_ref, version_key, category) DO UPDATE SET
				eps = EXCLUDED.eps, alpha = EXCLUDED.alpha, tier = EXCLUDED.tier, cycle = EXCLUDED.cycle,
				n = EXCLUDED.n, k = EXCLUDED.k, audit_n = EXCLUDED.audit_n, audit_k = EXCLUDED.audit_k,
				history = EXCLUDED.history, updated_at = EXCLUDED.updated_at`,
			s.workspace.ID, agentRef, versionKey, q.Category, q.Eps, q.Alpha, string(q.Tier),
			q.Cycle, q.N, q.K, q.AuditN, q.AuditK, histBytes, q.UpdatedAt)
		if err != nil {
			return 0, 0, nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, 0, nil, err
	}
	return applied, skipped, quals, nil
}

// --------------------------------------------------------------- approvals

const approvalSelect = `SELECT id, agent_id, decision_id, tool_name, category, args_sha256, arguments,
       task_id, reasoning, risk_score, status, reviewer, note,
       delivery_status, delivery_attempts, delivery_error, delivered_at, created_at, resolved_at
  FROM approvals WHERE workspace_id = $1`

func scanApproval(r pgx.Row) (Approval, error) {
	var a Approval
	err := r.Scan(&a.ID, &a.AgentID, &a.DecisionID, &a.ToolName, &a.Category, &a.ArgsSHA256, &a.Arguments,
		&a.TaskID, &a.Reasoning, &a.RiskScore, &a.Status, &a.Reviewer, &a.Note,
		&a.DeliveryStatus, &a.DeliveryAttempts, &a.DeliveryError, &a.DeliveredAt, &a.CreatedAt, &a.ResolvedAt)
	a.CreatedAt = a.CreatedAt.UTC()
	if a.ResolvedAt != nil {
		t := a.ResolvedAt.UTC()
		a.ResolvedAt = &t
	}
	if a.DeliveredAt != nil {
		t := a.DeliveredAt.UTC()
		a.DeliveredAt = &t
	}
	return a, err
}

func (s *PostgresStore) Approvals(ctx context.Context, status, agentID string) ([]Approval, error) {
	rows, err := s.pool.Query(ctx, approvalSelect+` AND ($2 = '' OR status = $2) AND ($3 = '' OR agent_id = $3)
		ORDER BY created_at DESC, id DESC`, s.workspace.ID, status, agentID)
	return many(rows, err, scanApproval)
}

func (s *PostgresStore) Approval(ctx context.Context, id string) (Approval, error) {
	rows, err := s.pool.Query(ctx, approvalSelect+` AND id = $2`, s.workspace.ID, id)
	return one(rows, err, scanApproval)
}

func (s *PostgresStore) CreateApproval(ctx context.Context, a Approval) error {
	var args any
	if len(a.Arguments) > 0 && json.Valid(a.Arguments) {
		args = []byte(a.Arguments)
	}
	if a.DeliveryStatus == "" {
		a.DeliveryStatus = "not_applicable"
	}
	return s.exec(ctx, ErrDangling, `INSERT INTO approvals (id, workspace_id, agent_id, decision_id, tool_name, category,
		args_sha256, arguments, task_id, reasoning, risk_score, status, reviewer, note,
		delivery_status, delivery_attempts, delivery_error, delivered_at, created_at, resolved_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)`,
		a.ID, s.workspace.ID, a.AgentID, a.DecisionID, a.ToolName, a.Category, a.ArgsSHA256, args,
		a.TaskID, a.Reasoning, a.RiskScore, a.Status, a.Reviewer, a.Note,
		a.DeliveryStatus, a.DeliveryAttempts, a.DeliveryError, a.DeliveredAt, a.CreatedAt, a.ResolvedAt)
}

func (s *PostgresStore) ResolveApproval(ctx context.Context, id, status, reviewer, note string, resolvedAt time.Time) (Approval, error) {
	delivStatus := "not_applicable"
	if status == "approved" {
		delivStatus = "pending"
	}
	tag, err := s.pool.Exec(ctx, `UPDATE approvals SET status = $3, reviewer = $4, note = $5, resolved_at = $6, delivery_status = $7
		WHERE workspace_id = $1 AND id = $2 AND status = 'pending'`,
		s.workspace.ID, id, status, reviewer, note, resolvedAt, delivStatus)
	if err != nil {
		return Approval{}, err
	}
	if tag.RowsAffected() == 0 {
		if _, err := s.Approval(ctx, id); err != nil {
			return Approval{}, err
		}
		return Approval{}, ErrAlreadyResolved
	}
	return s.Approval(ctx, id)
}

func (s *PostgresStore) UpdateApprovalDelivery(ctx context.Context, id, deliveryStatus, deliveryError string, attempts int, deliveredAt *time.Time) (Approval, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE approvals SET delivery_status = $3, delivery_error = $4, delivery_attempts = $5, delivered_at = $6
		WHERE workspace_id = $1 AND id = $2`,
		s.workspace.ID, id, deliveryStatus, deliveryError, attempts, deliveredAt)
	if err != nil {
		return Approval{}, err
	}
	if tag.RowsAffected() == 0 {
		return Approval{}, ErrNotFound
	}
	return s.Approval(ctx, id)
}

// --------------------------------------------------------------- task runs

const taskRunSelect = `SELECT id, agent_id, contract_id, category, title, status, outcome_verified,
       unintended_changes, human_reviews, autonomous, authority, changes, verification, steps, created_at, updated_at
  FROM task_runs WHERE workspace_id = $1`

func scanTaskRun(r pgx.Row) (TaskRun, error) {
	var tr TaskRun
	err := r.Scan(&tr.ID, &tr.AgentID, &tr.ContractID, &tr.Category, &tr.Title, &tr.Status, &tr.OutcomeVerified,
		&tr.UnintendedChanges, &tr.HumanReviews, &tr.Autonomous, &tr.Authority, &tr.Changes, &tr.Verification,
		&tr.Steps, &tr.CreatedAt, &tr.UpdatedAt)
	tr.CreatedAt, tr.UpdatedAt = tr.CreatedAt.UTC(), tr.UpdatedAt.UTC()
	return tr, err
}

func (s *PostgresStore) TaskRuns(ctx context.Context, agentID, category, status string, limit int) ([]TaskRun, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.pool.Query(ctx, taskRunSelect+` AND ($2 = '' OR agent_id = $2) AND ($3 = '' OR category = $3)
		AND ($4 = '' OR status = $4) ORDER BY created_at DESC, id DESC LIMIT $5`,
		s.workspace.ID, agentID, category, status, limit)
	return many(rows, err, scanTaskRun)
}

func (s *PostgresStore) TaskRun(ctx context.Context, id string) (TaskRun, error) {
	rows, err := s.pool.Query(ctx, taskRunSelect+` AND id = $2`, s.workspace.ID, id)
	return one(rows, err, scanTaskRun)
}

func (s *PostgresStore) CreateTaskRun(ctx context.Context, tr TaskRun) error {
	return s.exec(ctx, ErrDangling, `INSERT INTO task_runs (id, workspace_id, agent_id, contract_id, category, title,
		status, outcome_verified, unintended_changes, human_reviews, autonomous, authority, changes, verification, steps,
		created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)`,
		tr.ID, s.workspace.ID, tr.AgentID, tr.ContractID, tr.Category, tr.Title, tr.Status, tr.OutcomeVerified,
		tr.UnintendedChanges, tr.HumanReviews, tr.Autonomous, []byte(defaultJSON(tr.Authority, "{}")),
		[]byte(defaultJSON(tr.Changes, "[]")), []byte(defaultJSON(tr.Verification, "{}")),
		[]byte(defaultJSON(tr.Steps, "[]")), tr.CreatedAt, tr.UpdatedAt)
}
