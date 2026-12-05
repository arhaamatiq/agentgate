// Package feed is the gateway's live decision feed: the most recent
// decisions in a fixed-size memory buffer, plus fan-out to subscribers.
//
// It is an observation channel, not the audit log. It is lossy by design
// (old decisions fall out of the buffer, a subscriber that cannot keep up is
// dropped) so that it can never slow down or fail a decision. The durable,
// tamper-evident record stays in package audit.
package feed

import (
	"errors"
	"sync"
	"time"

	"github.com/arhaamatiq/agentgate/gateway/internal/audit"
)

const (
	// MaxSubscribers bounds concurrent live streams per gateway.
	MaxSubscribers = 64
	// subscriberBuffer is how far a subscriber may fall behind before it is
	// dropped. It reconnects and resumes from the buffer.
	subscriberBuffer = 256
)

var (
	ErrTooManySubscribers = errors.New("decision feed has too many subscribers")
	ErrClosed             = errors.New("decision feed is closed")
)

// Feed holds published events as read-only values: nothing may modify an
// event after Publish.
type Feed struct {
	mu     sync.Mutex
	ring   []*audit.Event
	next   int // index the next event is written to
	n      int // events held, at most len(ring)
	subs   map[*Subscription]struct{}
	closed bool
}

func New(capacity int) *Feed {
	if capacity < 1 {
		capacity = 1
	}
	return &Feed{ring: make([]*audit.Event, capacity), subs: map[*Subscription]struct{}{}}
}

// Publish stores ev and hands it to every subscriber. It never blocks: a
// subscriber whose channel is full is disconnected instead of waited for.
func (f *Feed) Publish(ev *audit.Event) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ring[f.next] = ev
	f.next = (f.next + 1) % len(f.ring)
	if f.n < len(f.ring) {
		f.n++
	}
	for s := range f.subs {
		select {
		case s.ch <- ev:
		default:
			delete(f.subs, s)
			close(s.ch)
		}
	}
}

// at returns the i-th newest event (0 is the newest). Caller holds mu.
func (f *Feed) at(i int) *audit.Event {
	return f.ring[((f.next-1-i)%len(f.ring)+len(f.ring))%len(f.ring)]
}

func (f *Feed) Len() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.n
}

func (f *Feed) Cap() int { return len(f.ring) }

// Query selects buffered events. Empty fields match everything.
type Query struct {
	Agent   string
	Tool    string
	Verdict string
	Since   time.Time // events at or after this time
	Limit   int       // <= 0: no limit
}

// Recent returns the matching events, newest first.
func (f *Feed) Recent(q Query) []*audit.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []*audit.Event{}
	for i := 0; i < f.n && (q.Limit <= 0 || len(out) < q.Limit); i++ {
		ev := f.at(i)
		if (q.Agent != "" && ev.AgentID != q.Agent) || (q.Tool != "" && ev.ToolName != q.Tool) ||
			(q.Verdict != "" && ev.Verdict != q.Verdict) {
			continue
		}
		if !q.Since.IsZero() {
			// Decisions finish out of order, so an older one does not end the scan.
			if ts, err := time.Parse(time.RFC3339Nano, ev.TS); err != nil || ts.Before(q.Since) {
				continue
			}
		}
		out = append(out, ev)
	}
	return out
}

// Subscription is one live stream. C is closed when the subscriber fell too
// far behind or the feed was closed.
type Subscription struct {
	C  <-chan *audit.Event
	ch chan *audit.Event
	f  *Feed
}

// Subscribe starts a live stream. If afterID names an event still in the
// buffer, the events published after it are returned as backlog, oldest
// first; the stream on C continues from there with no gap and no repeat.
// An unknown or empty afterID yields no backlog.
func (f *Feed) Subscribe(afterID string) (*Subscription, []*audit.Event, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil, nil, ErrClosed
	}
	if len(f.subs) >= MaxSubscribers {
		return nil, nil, ErrTooManySubscribers
	}
	var backlog []*audit.Event
	if afterID != "" {
		for i := 0; i < f.n; i++ {
			if f.at(i).EventID == afterID {
				for j := i - 1; j >= 0; j-- {
					backlog = append(backlog, f.at(j))
				}
				break
			}
		}
	}
	ch := make(chan *audit.Event, subscriberBuffer)
	s := &Subscription{C: ch, ch: ch, f: f}
	f.subs[s] = struct{}{}
	return s, backlog, nil
}

// Close ends the subscription. Safe to call more than once and after the
// feed dropped it.
func (s *Subscription) Close() {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	if _, ok := s.f.subs[s]; ok {
		delete(s.f.subs, s)
		close(s.ch)
	}
}

// Close ends every stream and refuses new ones, so a server shutdown is not
// held open by streaming connections. Publishing stays safe.
func (f *Feed) Close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	for s := range f.subs {
		delete(f.subs, s)
		close(s.ch)
	}
}
