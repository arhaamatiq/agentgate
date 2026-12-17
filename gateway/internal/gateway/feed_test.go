package gateway

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/arhaamatiq/agentgate/gateway/internal/audit"
	"github.com/arhaamatiq/agentgate/gateway/internal/judge"
	"github.com/arhaamatiq/agentgate/gateway/internal/state"
)

func feedGateway(t *testing.T, sink audit.Sink, edit func(*Config)) (*Gateway, *httptest.Server) {
	t.Helper()
	cfg := testConfig()
	cfg.Feed.Enabled = true
	if edit != nil {
		edit(cfg)
	}
	g := New(cfg, judge.None{}, state.NewMemory(), sink, NewMetrics())
	srv := httptest.NewServer(g.Handler())
	t.Cleanup(func() {
		g.CloseStreams() // or Close would wait for the open streams
		srv.Close()
	})
	return g, srv
}

type decisionsBody struct {
	Decisions []audit.Event `json:"decisions"`
	Buffered  int           `json:"buffered"`
	Capacity  int           `json:"capacity"`
}

func getDecisions(t *testing.T, url string) (int, decisionsBody) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body decisionsBody
	if resp.StatusCode == http.StatusOK {
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
	}
	return resp.StatusCode, body
}

// sseEvent is one parsed Server-Sent Event; comment is set for ": ..." lines.
type sseEvent struct{ id, event, data, comment string }

// openStream connects and returns a channel of parsed events, closed at EOF.
func openStream(t *testing.T, url string, header http.Header) <-chan sseEvent {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("stream: status %d, content type %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	out := make(chan sseEvent, 64)
	go func() {
		defer close(out)
		var ev sseEvent
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			line := sc.Text()
			switch {
			case line == "":
				if ev != (sseEvent{}) {
					out <- ev
				}
				ev = sseEvent{}
			case strings.HasPrefix(line, ":"):
				ev.comment = strings.TrimSpace(line[1:])
			case strings.HasPrefix(line, "id: "):
				ev.id = line[4:]
			case strings.HasPrefix(line, "event: "):
				ev.event = line[7:]
			case strings.HasPrefix(line, "data: "):
				ev.data = line[6:]
			}
		}
	}()
	return out
}

func next(t *testing.T, ch <-chan sseEvent) sseEvent {
	t.Helper()
	select {
	case ev, ok := <-ch:
		if !ok {
			t.Fatal("stream ended")
		}
		return ev
	case <-time.After(5 * time.Second):
		t.Fatal("no event within 5 s")
	}
	return sseEvent{}
}

func TestFeedRoutesAbsentWhenDisabled(t *testing.T) {
	g := New(testConfig(), judge.None{}, state.NewMemory(), audit.Discard{}, NewMetrics())
	srv := httptest.NewServer(g.Handler())
	defer srv.Close()
	g.Decide(context.Background(), check("reporting-agent", "execute_sql", safeCall))
	for _, path := range []string{"/v1/decisions", "/v1/decisions/stream"} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: status %d with the feed off, want 404", path, resp.StatusCode)
		}
	}
	g.CloseStreams() // must be a no-op without a feed
}

func TestFeedListsDecisionsNewestFirst(t *testing.T) {
	g, srv := feedGateway(t, audit.Discard{}, nil)
	g.Decide(context.Background(), check("reporting-agent", "execute_sql", safeCall))
	g.Decide(context.Background(), check("reporting-agent", "execute_sql", `{"query": "DROP TABLE sales"}`))
	g.Decide(context.Background(), check("intruder", "read_file", `{"path": "/etc/passwd"}`))

	status, body := getDecisions(t, srv.URL+"/v1/decisions")
	if status != http.StatusOK || body.Buffered != 3 || body.Capacity != defaultFeedBuffer || len(body.Decisions) != 3 {
		t.Fatalf("status %d, %d decisions, buffered %d, capacity %d", status, len(body.Decisions), body.Buffered, body.Capacity)
	}
	newest, oldest := body.Decisions[0], body.Decisions[2]
	if newest.AgentID != "intruder" || newest.Policy != "unknown_agent" || newest.Verdict != "block" {
		t.Fatalf("newest: %+v", newest)
	}
	var args struct{ Query string }
	_ = json.Unmarshal(oldest.Arguments, &args)
	if oldest.Verdict != "allow" || oldest.Tier != 1 || oldest.EventID == "" || !strings.HasPrefix(args.Query, "SELECT region") {
		t.Fatalf("oldest: %+v", oldest)
	}

	for query, want := range map[string]int{
		"?verdict=block": 2, "?agent=reporting-agent": 2, "?tool=read_file": 1, "?limit=1": 1,
		"?agent=reporting-agent&verdict=allow": 1, "?since=2999-01-01T00:00:00Z": 0,
	} {
		if _, b := getDecisions(t, srv.URL+"/v1/decisions"+query); len(b.Decisions) != want {
			t.Errorf("%s: %d decisions, want %d", query, len(b.Decisions), want)
		}
	}
	for _, bad := range []string{"?verdict=maybe", "?limit=0", "?limit=x", "?since=yesterday"} {
		if status, _ := getDecisions(t, srv.URL+"/v1/decisions"+bad); status != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", bad, status)
		}
	}
}

func TestFeedEmptyListIsAnArray(t *testing.T) {
	_, srv := feedGateway(t, audit.Discard{}, nil)
	resp, err := http.Get(srv.URL + "/v1/decisions")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(b), `"decisions":[]`) {
		t.Fatalf("got %s", b)
	}
}

func TestFeedTokenRequired(t *testing.T) {
	_, srv := feedGateway(t, audit.Discard{}, func(c *Config) { c.Feed.Token = "s3cret" })
	for _, path := range []string{"/v1/decisions", "/v1/decisions/stream"} {
		for auth, want := range map[string]int{"": 401, "Bearer wrong": 401, "s3cret": 401, "Bearer s3cret": 200} {
			ctx, cancel := context.WithCancel(context.Background())
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+path, nil)
			if auth != "" {
				req.Header.Set("Authorization", auth)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != want {
				t.Errorf("%s with Authorization %q: status %d, want %d", path, auth, resp.StatusCode, want)
			}
			cancel()
			resp.Body.Close()
		}
	}
	// The decision API itself is not behind the feed token.
	resp, err := http.Post(srv.URL+"/v1/check", "application/json",
		strings.NewReader(`{"agent_id":"reporting-agent","tool_name":"execute_sql","arguments":`+safeCall+`}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("check: %v, %v", resp, err)
	}
	resp.Body.Close()
}

func TestFeedStreamsDecisionsLive(t *testing.T) {
	g, srv := feedGateway(t, audit.Discard{}, nil)
	g.Decide(context.Background(), check("reporting-agent", "execute_sql", safeCall)) // before the stream: not replayed
	stream := openStream(t, srv.URL+"/v1/decisions/stream", nil)

	res := g.Decide(context.Background(), check("reporting-agent", "execute_sql", `{"query": "DROP TABLE sales"}`))
	got := next(t, stream)
	var ev audit.Event
	if err := json.Unmarshal([]byte(got.data), &ev); err != nil {
		t.Fatalf("data %q: %v", got.data, err)
	}
	if got.event != "decision" || got.id != res.DecisionID || ev.EventID != res.DecisionID ||
		ev.Verdict != "block" || ev.Policy != res.Policy || ev.Reasoning != res.Reasoning || ev.AgentID != "reporting-agent" {
		t.Fatalf("event %+v does not match the decision %+v", got, res)
	}
}

func TestFeedStreamResumesAfterLastEventID(t *testing.T) {
	g, srv := feedGateway(t, audit.Discard{}, nil)
	var ids []string
	for i := 0; i < 3; i++ {
		ids = append(ids, g.Decide(context.Background(), check("reporting-agent", "execute_sql", safeCall)).DecisionID)
	}
	stream := openStream(t, srv.URL+"/v1/decisions/stream", http.Header{"Last-Event-ID": {ids[0]}})
	live := g.Decide(context.Background(), check("reporting-agent", "execute_sql", safeCall)).DecisionID
	for _, want := range []string{ids[1], ids[2], live} {
		if got := next(t, stream).id; got != want {
			t.Fatalf("got %s, want %s", got, want)
		}
	}
}

// recordThenFail keeps the event it was handed and then rejects it.
type recordThenFail struct {
	audit.Discard
	got *audit.Event
}

func (s *recordThenFail) Record(_ context.Context, ev *audit.Event) error {
	s.got = ev
	return audit.ErrUnavailable
}

func TestFeedShowsFinalVerdictAfterAuditFailure(t *testing.T) {
	sink := &recordThenFail{}
	g, srv := feedGateway(t, sink, nil)
	res := g.Decide(context.Background(), check("reporting-agent", "execute_sql", safeCall))
	if res.Verdict != "block" || res.Policy != "audit_unavailable" {
		t.Fatalf("precondition: %+v", res)
	}
	_, body := getDecisions(t, srv.URL+"/v1/decisions")
	if len(body.Decisions) != 1 {
		t.Fatalf("%d decisions", len(body.Decisions))
	}
	ev := body.Decisions[0]
	if ev.Verdict != "block" || ev.Policy != "audit_unavailable" || !ev.FailClosed || ev.Reasoning != res.Reasoning ||
		ev.EventID != res.DecisionID {
		t.Fatalf("the feed shows %+v, but the caller got %+v", ev, res)
	}
	// The sink's event is its own: publishing must not have rewritten it.
	if sink.got.Verdict != "allow" || sink.got.Policy == "audit_unavailable" {
		t.Fatalf("the audit sink's event was modified: %+v", sink.got)
	}
}

func TestFeedStreamEndsOnShutdown(t *testing.T) {
	g, srv := feedGateway(t, audit.Discard{}, nil)
	stream := openStream(t, srv.URL+"/v1/decisions/stream", nil)
	g.Decide(context.Background(), check("reporting-agent", "execute_sql", safeCall))
	next(t, stream)

	g.CloseStreams()
	select {
	case _, open := <-stream:
		if open {
			t.Fatal("got an event after shutdown")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("stream still open after CloseStreams")
	}
	resp, err := http.Get(srv.URL + "/v1/decisions/stream")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("new stream during shutdown: status %d, want 503", resp.StatusCode)
	}
}

func TestFeedStreamHeartbeat(t *testing.T) {
	old := streamHeartbeat
	streamHeartbeat = 20 * time.Millisecond
	defer func() { streamHeartbeat = old }()
	_, srv := feedGateway(t, audit.Discard{}, nil)
	if got := next(t, openStream(t, srv.URL+"/v1/decisions/stream", nil)); got.comment != "ping" {
		t.Fatalf("got %+v, want a ping comment", got)
	}
}

func TestFeedConfigFromEnv(t *testing.T) {
	c, err := LoadConfig("")
	if err != nil || c.Feed.Enabled || c.Feed.Buffer != defaultFeedBuffer || c.Feed.Token != "" {
		t.Fatalf("defaults: %+v, %v", c.Feed, err)
	}
	t.Setenv("AGENTGATE_DECISION_FEED", "true")
	t.Setenv("AGENTGATE_FEED_BUFFER", "50")
	t.Setenv("AGENTGATE_FEED_TOKEN", "tok")
	c, err = LoadConfig("")
	if err != nil || !c.Feed.Enabled || c.Feed.Buffer != 50 || c.Feed.Token != "tok" {
		t.Fatalf("from env: %+v, %v", c.Feed, err)
	}
	t.Setenv("AGENTGATE_FEED_BUFFER", "-3")
	if c, _ = LoadConfig(""); c.Feed.Buffer != defaultFeedBuffer {
		t.Fatalf("a non-positive buffer must fall back to the default, got %d", c.Feed.Buffer)
	}
}

// What the feed costs a decision the rules settle: with it off, a nil check;
// with it on and nobody listening, one copy into the ring.
func BenchmarkDecideRulePath(b *testing.B) {
	for _, on := range []bool{false, true} {
		name := "feed_off"
		if on {
			name = "feed_on"
		}
		b.Run(name, func(b *testing.B) {
			cfg := testConfig()
			cfg.Feed.Enabled = on
			g := New(cfg, judge.None{}, state.NewMemory(), audit.Discard{}, NewMetrics())
			args := json.RawMessage(`{"query":"SELECT region, SUM(amount) FROM sales GROUP BY region"}`)
			ctx := context.Background()
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				req := CheckRequest{AgentID: "reporting-agent", ToolName: "execute_sql", Arguments: args}
				if g.Decide(ctx, &req).Verdict != "allow" {
					b.Fatal("the benchmark call must be allowed by the rules")
				}
			}
		})
	}
}
