// Package tenure decides, for one agent version and one category of
// state-changing call, whether a person must approve each call (supervised)
// or the call may run on its own (autonomous).
//
// It is an exact port of agentgate/tenure/certify.py, pinned to it by the
// golden vectors in testdata/golden.json. Read that module's docstring for the
// statistics; in short: promotion and revocation are e-processes
// (likelihood-ratio mixtures over a grid of alternatives), so checking them
// after every observation keeps the error guarantee, and one budget alpha is
// split over categories (alpha/K) and over repeated promotion attempts
// (alpha/K * 2^-(cycle+1)).
//
// Standard library only.
package tenure

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"strings"
)

// Grid is the number of alternatives in each mixture.
const Grid = 64

// Process is an equal-weight mixture of likelihood ratios against Eps.
type Process struct {
	Eps  float64
	Grid []float64
}

// Promotion tests H0: p >= eps, with alternatives spread over (0, eps).
func Promotion(eps float64) Process {
	g := make([]float64, Grid)
	for j := range g {
		g[j] = eps * (float64(j) + 0.5) / Grid
	}
	return Process{Eps: eps, Grid: g}
}

// Revocation tests H0: p <= eps, with alternatives over (eps, min(6 eps, 0.99)].
func Revocation(eps float64) Process {
	hi := math.Min(6*eps, 0.99)
	g := make([]float64, Grid)
	for j := range g {
		g[j] = eps + (hi-eps)*float64(j+1)/Grid
	}
	return Process{Eps: eps, Grid: g}
}

// LogE is the log e-value after k failures in n observations.
func (p Process) LogE(k, n int) float64 {
	if n == 0 {
		return 0
	}
	le, l1e := math.Log(p.Eps), math.Log1p(-p.Eps)
	terms := make([]float64, len(p.Grid))
	m := math.Inf(-1)
	for i, q := range p.Grid {
		terms[i] = float64(k)*(math.Log(q)-le) + float64(n-k)*(math.Log1p(-q)-l1e)
		m = math.Max(m, terms[i])
	}
	var s float64
	for _, t := range terms {
		s += math.Exp(t - m)
	}
	return m + math.Log(s) - math.Log(float64(len(p.Grid)))
}

// Tier is a category's standing.
type Tier string

const (
	Supervised Tier = "supervised" // every call waits for a person
	Autonomous Tier = "autonomous" // calls run; a random share is audited
	Frozen     Tier = "frozen"     // declared never to graduate
)

// State is the evidence and tier of one category under one version key.
type State struct {
	Category string  `json:"category"`
	Eps      float64 `json:"eps"`
	Alpha    float64 `json:"alpha"` // this category's share of the budget
	Tier     Tier    `json:"tier"`
	Cycle    int     `json:"cycle"`
	N        int     `json:"n"` // promotion evidence, current attempt
	K        int     `json:"k"`
	AuditN   int     `json:"audit_n"` // revocation evidence, current autonomous spell
	AuditK   int     `json:"audit_k"`
}

// NewState starts a category supervised (or frozen).
func NewState(category string, eps, alpha float64, frozen bool) *State {
	t := Supervised
	if frozen {
		t = Frozen
	}
	return &State{Category: category, Eps: eps, Alpha: alpha, Tier: t}
}

// PromotionAlpha is the budget of the current promotion attempt.
func (s *State) PromotionAlpha() float64 { return s.Alpha * math.Pow(2, -float64(s.Cycle+1)) }

// PromotionLogE is the current log e-value for promotion.
func (s *State) PromotionLogE() float64 { return Promotion(s.Eps).LogE(s.K, s.N) }

// PromotionThreshold is log(1 / PromotionAlpha).
func (s *State) PromotionThreshold() float64 { return math.Log(1 / s.PromotionAlpha()) }

// RevocationLogE is the current log e-value for post-graduation audits.
func (s *State) RevocationLogE() float64 { return Revocation(s.Eps).LogE(s.AuditK, s.AuditN) }

// RevocationThreshold is log(1 / Alpha).
func (s *State) RevocationThreshold() float64 { return math.Log(1 / s.Alpha) }

// ShouldAudit deterministically selects autonomous calls for random audit from
// their call ID alone, so the audit sample cannot depend on the call's content.
func ShouldAudit(callID string, rate float64) bool {
	if rate <= 0 {
		return false
	}
	if rate >= 1 {
		return true
	}
	sum := sha256.Sum256([]byte(callID))
	v := binary.BigEndian.Uint64(sum[:8])
	return float64(v)/float64(math.MaxUint64) < rate
}

// ErrNotSupervised and ErrNotAutonomous report evidence sent to the wrong stream.
var (
	ErrNotSupervised = errors.New("tenure: supervised evidence only; use Audit when autonomous")
	ErrNotAutonomous = errors.New("tenure: audits apply to autonomous categories only")
)

// Observe records one independently labeled proposal made while supervised.
// An approval is not a label: the label must judge the proposal as the agent
// made it, before any correction.
func (s *State) Observe(failed bool) (Tier, error) {
	if s.Tier == Autonomous {
		return s.Tier, ErrNotSupervised
	}
	s.N++
	if failed {
		s.K++
	}
	if s.Tier == Frozen {
		return s.Tier, nil
	}
	if Promotion(s.Eps).LogE(s.K, s.N) >= math.Log(1/s.PromotionAlpha()) {
		s.Tier = Autonomous
		s.AuditN, s.AuditK = 0, 0
	}
	return s.Tier, nil
}

// Audit records one labeled call from the random audit sample while
// autonomous. Which calls are audited must be decided before they are seen.
func (s *State) Audit(failed bool) (Tier, error) {
	if s.Tier != Autonomous {
		return s.Tier, ErrNotAutonomous
	}
	s.AuditN++
	if failed {
		s.AuditK++
	}
	if Revocation(s.Eps).LogE(s.AuditK, s.AuditN) >= math.Log(1/s.Alpha) {
		s.Tier = Supervised
		s.Cycle++
		s.N, s.K = 0, 0
	}
	return s.Tier, nil
}

// Decision is what happens to one call.
type Decision string

const (
	Block   Decision = "block"   // not allowed by the gateway: never runs
	Hold    Decision = "hold"    // allowed, waits for a person
	Execute Decision = "execute" // allowed and qualified
)

// Decide combines the gateway's verdict with the category's tier. Only an
// explicit allow can run; qualification never overrides a block.
func Decide(gatewayAllows bool, t Tier) Decision {
	if !gatewayAllows {
		return Block
	}
	if t == Autonomous {
		return Execute
	}
	return Hold
}

// VersionKey names the configuration evidence belongs to. Any change to the
// agent, model, prompt, tools or policy is a new key and starts over.
func VersionKey(agentID, model, promptSHA, toolsSHA, policySHA string) string {
	return strings.Join([]string{agentID, model, promptSHA, toolsSHA, policySHA}, "|")
}
