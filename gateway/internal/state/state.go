// Package state holds what gateway replicas must share:
//
//   - Session trajectories. The judge sees the last 10 calls of a session to
//     catch read-then-exfiltrate chains; with several replicas behind a load
//     balancer, consecutive calls land on different pods.
//   - Judge verdicts. An LLM judgement costs ~1-3 s and money; an identical
//     escalation (same scope, call, and trajectory) reuses it.
//   - Per-agent rate limits (scope max_rate), enforced across replicas.
//
// Memory is a single-process implementation; Redis is the shared one.
package state

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// ErrApprovalConflict is returned when an approval_id already exists with
// different bound (agent_id, tool_name, args_sha256) fields.
var ErrApprovalConflict = errors.New("approval_id already bound to a different call")

// ApprovalRecord is a single-use authorization bound to one exact tool call.
type ApprovalRecord struct {
	ID         string    `json:"approval_id"`
	AgentID    string    `json:"agent_id"`
	ToolName   string    `json:"tool_name"`
	ArgsSHA256 string    `json:"args_sha256"`
	Reviewer   string    `json:"reviewer"`
	Note       string    `json:"note,omitempty"`
	ExpiresAt  time.Time `json:"expires_at"`
	Used       bool      `json:"used"`
}

type HistoryEntry struct {
	ToolName      string `json:"tool_name"`
	ArgumentsJSON string `json:"arguments_json"`
	Verdict       string `json:"verdict"`
}

type CachedVerdict struct {
	Allow      bool    `json:"allow"`
	Confidence float64 `json:"confidence"`
	Reasoning  string  `json:"reasoning"`
	Policy     string  `json:"policy"`
	Severity   string  `json:"severity"`
	Model      string  `json:"model"`
}

type Store interface {
	History(ctx context.Context, session string, n int) ([]HistoryEntry, error)
	AppendHistory(ctx context.Context, session string, e HistoryEntry, keep int) error
	CacheGet(ctx context.Context, key string) (*CachedVerdict, error)
	CacheSet(ctx context.Context, key string, v CachedVerdict, ttl time.Duration) error
	// Allow records one call and reports whether the key is within limit
	// calls per window (sliding window).
	Allow(ctx context.Context, key string, limit int, window time.Duration) (bool, error)

	// Single-use approvals shared across replicas. GrantApproval is idempotent
	// for identical (agent_id, tool_name, args_sha256) bindings and never
	// overwrites or resurrects an existing record. ConsumeApproval atomically
	// verifies unused/unexpired/bound match and marks the approval used.
	GrantApproval(ctx context.Context, a ApprovalRecord) (ApprovalRecord, bool, error)
	GetApproval(ctx context.Context, id string) (ApprovalRecord, bool, error)
	ConsumeApproval(ctx context.Context, id, agentID, toolName, argsSHA256 string, now time.Time) (ApprovalRecord, bool, error)

	Ping(ctx context.Context) error
	Close() error
}

// ---------------------------------------------------------------- memory

type Memory struct {
	mu           sync.Mutex
	history      map[string][]HistoryEntry
	cache        map[string]memCached
	windows      map[string][]time.Time
	approvals    map[string]ApprovalRecord
	approvalFile string
}

type memCached struct {
	v   CachedVerdict
	exp time.Time
}

func NewMemory() *Memory {
	return &Memory{
		history:   map[string][]HistoryEntry{},
		cache:     map[string]memCached{},
		windows:   map[string][]time.Time{},
		approvals: map[string]ApprovalRecord{},
	}
}

// NewFileMemory returns a Memory store whose single-use approvals persist
// durably to path (atomic temp-file + fsync + rename) across restarts.
func NewFileMemory(approvalPath string) (*Memory, error) {
	m := NewMemory()
	m.approvalFile = approvalPath
	if approvalPath == "" {
		return m, nil
	}
	raw, err := os.ReadFile(approvalPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return m, nil
		}
		return nil, err
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &m.approvals); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func (m *Memory) persistApprovalsLocked() error {
	if m.approvalFile == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(m.approvalFile), 0o755); err != nil {
		return err
	}
	data, err := json.Marshal(m.approvals)
	if err != nil {
		return err
	}
	tmp := m.approvalFile + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, m.approvalFile)
}

func (m *Memory) History(_ context.Context, session string, n int) ([]HistoryEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	h := m.history[session]
	if len(h) > n {
		h = h[len(h)-n:]
	}
	return append([]HistoryEntry(nil), h...), nil
}

func (m *Memory) AppendHistory(_ context.Context, session string, e HistoryEntry, keep int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	h := append(m.history[session], e)
	if len(h) > keep {
		h = h[len(h)-keep:]
	}
	m.history[session] = h
	return nil
}

func (m *Memory) CacheGet(_ context.Context, key string) (*CachedVerdict, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.cache[key]
	if !ok || time.Now().After(c.exp) {
		return nil, nil
	}
	v := c.v
	return &v, nil
}

func (m *Memory) CacheSet(_ context.Context, key string, v CachedVerdict, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cache[key] = memCached{v, time.Now().Add(ttl)}
	return nil
}

func (m *Memory) Allow(_ context.Context, key string, limit int, window time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	w := m.windows[key][:0]
	for _, t := range m.windows[key] {
		if now.Sub(t) < window {
			w = append(w, t)
		}
	}
	w = append(w, now)
	m.windows[key] = w
	return len(w) <= limit, nil
}

func (m *Memory) GrantApproval(_ context.Context, a ApprovalRecord) (ApprovalRecord, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if cur, ok := m.approvals[a.ID]; ok {
		if cur.AgentID != a.AgentID || cur.ToolName != a.ToolName || cur.ArgsSHA256 != a.ArgsSHA256 {
			return ApprovalRecord{}, false, ErrApprovalConflict
		}
		return cur, false, nil
	}
	a.Used = false
	m.approvals[a.ID] = a
	if err := m.persistApprovalsLocked(); err != nil {
		delete(m.approvals, a.ID)
		return ApprovalRecord{}, false, err
	}
	return a, true, nil
}

func (m *Memory) GetApproval(_ context.Context, id string) (ApprovalRecord, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.approvals[id]
	return a, ok, nil
}

func (m *Memory) ConsumeApproval(_ context.Context, id, agentID, toolName, argsSHA256 string, now time.Time) (ApprovalRecord, bool, error) {
	if id == "" {
		return ApprovalRecord{}, false, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.approvals[id]
	if !ok || a.Used || now.After(a.ExpiresAt) {
		return ApprovalRecord{}, false, nil
	}
	if a.AgentID != agentID || a.ToolName != toolName || a.ArgsSHA256 != argsSHA256 {
		return ApprovalRecord{}, false, nil
	}
	a.Used = true
	m.approvals[id] = a
	if err := m.persistApprovalsLocked(); err != nil {
		a.Used = false
		m.approvals[id] = a
		return ApprovalRecord{}, false, err
	}
	return a, true, nil
}

func (m *Memory) Ping(context.Context) error { return nil }
func (m *Memory) Close() error               { return nil }

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
