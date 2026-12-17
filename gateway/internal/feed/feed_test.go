package feed

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/arhaamatiq/agentgate/gateway/internal/audit"
)

var t0 = time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)

// event i happened i seconds after t0.
func event(i int, agent, tool, verdict string) *audit.Event {
	return &audit.Event{
		EventID: fmt.Sprintf("e%d", i), TS: t0.Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano),
		AgentID: agent, ToolName: tool, Verdict: verdict,
	}
}

func ids(evs []*audit.Event) []string {
	out := make([]string, len(evs))
	for i, e := range evs {
		out[i] = e.EventID
	}
	return out
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestRecentIsNewestFirstAndBounded(t *testing.T) {
	f := New(3)
	if got := f.Recent(Query{}); got == nil || len(got) != 0 {
		t.Fatalf("empty feed: want an empty, non-nil slice, got %#v", got)
	}
	for i := 1; i <= 5; i++ {
		f.Publish(event(i, "a", "t", "allow"))
	}
	if f.Len() != 3 || f.Cap() != 3 {
		t.Fatalf("len %d cap %d, want 3 and 3", f.Len(), f.Cap())
	}
	if got := ids(f.Recent(Query{})); !equal(got, []string{"e5", "e4", "e3"}) {
		t.Fatalf("got %v", got)
	}
	if got := ids(f.Recent(Query{Limit: 2})); !equal(got, []string{"e5", "e4"}) {
		t.Fatalf("limit 2: got %v", got)
	}
}

func TestRecentFilters(t *testing.T) {
	f := New(10)
	f.Publish(event(1, "reporting", "execute_sql", "allow"))
	f.Publish(event(2, "reporting", "read_file", "block"))
	f.Publish(event(3, "support", "send_email", "allow"))
	f.Publish(event(4, "reporting", "execute_sql", "block"))

	for _, c := range []struct {
		name string
		q    Query
		want []string
	}{
		{"agent", Query{Agent: "reporting"}, []string{"e4", "e2", "e1"}},
		{"tool", Query{Tool: "execute_sql"}, []string{"e4", "e1"}},
		{"verdict", Query{Verdict: "block"}, []string{"e4", "e2"}},
		{"combined", Query{Agent: "reporting", Tool: "execute_sql", Verdict: "allow"}, []string{"e1"}},
		{"since is inclusive", Query{Since: t0.Add(3 * time.Second)}, []string{"e4", "e3"}},
		{"limit applies after filtering", Query{Agent: "reporting", Limit: 2}, []string{"e4", "e2"}},
		{"no match", Query{Agent: "nobody"}, []string{}},
	} {
		if got := ids(f.Recent(c.q)); !equal(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestSubscribeDeliversInOrder(t *testing.T) {
	f := New(10)
	f.Publish(event(1, "a", "t", "allow"))
	sub, backlog, err := f.Subscribe("")
	if err != nil || len(backlog) != 0 {
		t.Fatalf("backlog %v err %v: a fresh subscriber gets no history", backlog, err)
	}
	defer sub.Close()
	f.Publish(event(2, "a", "t", "allow"))
	f.Publish(event(3, "a", "t", "block"))
	for _, want := range []string{"e2", "e3"} {
		if got := (<-sub.C).EventID; got != want {
			t.Fatalf("got %s, want %s", got, want)
		}
	}
}

func TestSubscribeReplaysAfterKnownID(t *testing.T) {
	f := New(4)
	for i := 1; i <= 6; i++ { // buffer now holds e3..e6
		f.Publish(event(i, "a", "t", "allow"))
	}
	sub, backlog, _ := f.Subscribe("e4")
	defer sub.Close()
	if got := ids(backlog); !equal(got, []string{"e5", "e6"}) {
		t.Fatalf("backlog %v, want the events after e4, oldest first", got)
	}
	f.Publish(event(7, "a", "t", "allow"))
	if got := (<-sub.C).EventID; got != "e7" {
		t.Fatalf("live stream resumed at %s, want e7", got)
	}

	for _, id := range []string{"e7", "e1", "never-seen"} { // newest, evicted, unknown
		s, b, _ := f.Subscribe(id)
		if len(b) != 0 {
			t.Errorf("after %q: backlog %v, want none", id, ids(b))
		}
		s.Close()
	}
}

func TestSlowSubscriberIsDroppedNotWaitedFor(t *testing.T) {
	f := New(8)
	slow, _, _ := f.Subscribe("")
	fast, _, _ := f.Subscribe("")
	defer fast.Close()

	// Only the fast subscriber reads. A Publish that waited for the slow one
	// would hang here once its buffer is full.
	for i := 0; i < subscriberBuffer+10; i++ {
		f.Publish(event(i, "a", "t", "allow"))
		if ev, ok := <-fast.C; !ok || ev.EventID != fmt.Sprintf("e%d", i) {
			t.Fatalf("fast subscriber lost event %d", i)
		}
	}

	n := 0
	for range slow.C { // drained to the close that marks the drop
		n++
	}
	if n != subscriberBuffer {
		t.Fatalf("slow subscriber got %d events before being dropped, want %d", n, subscriberBuffer)
	}
	slow.Close() // closing a dropped subscription is a no-op, not a double close
}

func TestSubscriberLimitAndClose(t *testing.T) {
	f := New(4)
	subs := make([]*Subscription, MaxSubscribers)
	for i := range subs {
		s, _, err := f.Subscribe("")
		if err != nil {
			t.Fatal(err)
		}
		subs[i] = s
	}
	if _, _, err := f.Subscribe(""); !errors.Is(err, ErrTooManySubscribers) {
		t.Fatalf("got %v, want ErrTooManySubscribers", err)
	}
	subs[0].Close()
	subs[0].Close()
	extra, _, err := f.Subscribe("")
	if err != nil {
		t.Fatalf("a closed subscription must free its slot: %v", err)
	}

	f.Close()
	if _, ok := <-extra.C; ok {
		t.Fatal("Close must end open streams")
	}
	if _, _, err := f.Subscribe(""); !errors.Is(err, ErrClosed) {
		t.Fatalf("got %v, want ErrClosed", err)
	}
	f.Publish(event(1, "a", "t", "allow")) // still safe during shutdown
	if f.Len() != 1 {
		t.Fatal("publish after close lost the event")
	}
}

func TestConcurrentPublishSubscribeQuery(t *testing.T) {
	f := New(64)
	const publishers, each = 8, 500
	var wg sync.WaitGroup
	for p := 0; p < publishers; p++ {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			for i := 0; i < each; i++ {
				f.Publish(event(p*each+i, "a", "t", "allow"))
			}
		}(p)
	}
	stop := make(chan struct{})
	var readers sync.WaitGroup
	for r := 0; r < 4; r++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				s, _, err := f.Subscribe("e1")
				if err != nil {
					t.Error(err)
					return
				}
				f.Recent(Query{Agent: "a", Limit: 10})
				s.Close()
			}
		}()
	}
	wg.Wait()
	close(stop)
	readers.Wait()
	if f.Len() != 64 {
		t.Fatalf("len %d, want a full buffer", f.Len())
	}
}
