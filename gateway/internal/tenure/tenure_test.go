package tenure

import (
	"encoding/json"
	"math"
	"os"
	"testing"
)

type golden struct {
	Processes []struct {
		Kind string  `json:"kind"`
		Eps  float64 `json:"eps"`
		K    int     `json:"k"`
		N    int     `json:"n"`
		LogE float64 `json:"log_e"`
	} `json:"processes"`
	Sequences []struct {
		Eps   float64 `json:"eps"`
		Alpha float64 `json:"alpha"`
		Steps []struct {
			Op     string `json:"op"`
			Failed bool   `json:"failed"`
			Tier   Tier   `json:"tier"`
		} `json:"steps"`
		Final struct {
			Tier   Tier `json:"tier"`
			Cycle  int  `json:"cycle"`
			N      int  `json:"n"`
			K      int  `json:"k"`
			AuditN int  `json:"audit_n"`
			AuditK int  `json:"audit_k"`
		} `json:"final"`
	} `json:"sequences"`
}

func load(t *testing.T) golden {
	t.Helper()
	b, err := os.ReadFile("testdata/golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var g golden
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatal(err)
	}
	return g
}

// The Go port must give the Python module's e-values.
func TestGoldenProcesses(t *testing.T) {
	g := load(t)
	if len(g.Processes) == 0 {
		t.Fatal("no vectors")
	}
	for _, v := range g.Processes {
		p := Promotion(v.Eps)
		if v.Kind == "revocation" {
			p = Revocation(v.Eps)
		}
		got := p.LogE(v.K, v.N)
		if d := math.Abs(got - v.LogE); d > 1e-9*math.Max(1, math.Abs(v.LogE)) {
			t.Errorf("%s eps=%v k=%d n=%d: got %.15g want %.15g", v.Kind, v.Eps, v.K, v.N, got, v.LogE)
		}
	}
}

// And make the same promotion and revocation decisions, step by step.
func TestGoldenSequences(t *testing.T) {
	for i, seq := range load(t).Sequences {
		s := NewState("c", seq.Eps, seq.Alpha, false)
		for j, st := range seq.Steps {
			var got Tier
			var err error
			if st.Op == "observe" {
				got, err = s.Observe(st.Failed)
			} else {
				got, err = s.Audit(st.Failed)
			}
			if err != nil || got != st.Tier {
				t.Fatalf("sequence %d step %d (%s): got %s, %v; want %s", i, j, st.Op, got, err, st.Tier)
			}
		}
		f := seq.Final
		if s.Tier != f.Tier || s.Cycle != f.Cycle || s.N != f.N || s.K != f.K || s.AuditN != f.AuditN || s.AuditK != f.AuditK {
			t.Fatalf("sequence %d final state %+v, want %+v", i, *s, f)
		}
	}
}

func TestBlockIsFinal(t *testing.T) {
	for _, tier := range []Tier{Supervised, Autonomous, Frozen} {
		if Decide(false, tier) != Block {
			t.Fatalf("a gateway block ran under %s", tier)
		}
	}
	if Decide(true, Autonomous) != Execute || Decide(true, Supervised) != Hold || Decide(true, Frozen) != Hold {
		t.Fatal("allow mapped wrong")
	}
}

func TestFrozenNeverGraduates(t *testing.T) {
	s := NewState("delete", 0.10, 0.05, true)
	for i := 0; i < 5000; i++ {
		if tier, _ := s.Observe(false); tier != Frozen {
			t.Fatal("frozen category graduated")
		}
	}
}

func TestEvidenceGoesToTheRightStream(t *testing.T) {
	s := NewState("c", 0.10, 0.05, false)
	if _, err := s.Audit(false); err != ErrNotAutonomous {
		t.Fatal("audit accepted while supervised")
	}
	for s.Tier == Supervised {
		_, _ = s.Observe(false)
	}
	if _, err := s.Observe(false); err != ErrNotSupervised {
		t.Fatal("supervised evidence accepted while autonomous")
	}
}

func TestShouldAuditDeterministicAndCalibrated(t *testing.T) {
	if ShouldAudit("call-1", 0) {
		t.Fatal("rate 0 selected an audit")
	}
	if !ShouldAudit("call-1", 1) {
		t.Fatal("rate 1 skipped an audit")
	}
	a, b := ShouldAudit("same-id", 0.25), ShouldAudit("same-id", 0.25)
	if a != b {
		t.Fatal("ShouldAudit not deterministic")
	}
	const total = 10000
	hits := 0
	for i := 0; i < total; i++ {
		if ShouldAudit("call-"+string(rune(i/128))+"-"+string(rune(i%128))+"-"+jsonNumber(i), 0.10) {
			hits++
		}
	}
	rate := float64(hits) / total
	if math.Abs(rate-0.10) > 0.015 {
		t.Fatalf("empirical audit rate %.4f too far from 0.10", rate)
	}
}

func jsonNumber(i int) string {
	b, _ := json.Marshal(i)
	return string(b)
}
