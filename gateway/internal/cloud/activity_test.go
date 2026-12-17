package cloud

// Node probing and the activity relay, against real gateways: every decision
// in these tests is made by gateway.Decide and read back through its feed.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/arhaamatiq/agentgate/gateway/internal/audit"
	"github.com/arhaamatiq/agentgate/gateway/internal/gateway"
	"github.com/arhaamatiq/agentgate/gateway/internal/judge"
	"github.com/arhaamatiq/agentgate/gateway/internal/state"
)

type downStore struct{ state.Store }

func (downStore) Ping(context.Context) error { return context.DeadlineExceeded }

func TestProbe(t *testing.T) {
	a, _ := newAPI(t, Options{})

	healthy := a.node("healthy", startNode(t, nil).srv.URL)
	if healthy.Status != StatusOnline || healthy.Feed != FeedEnabled || healthy.StatusDetail != "" ||
		healthy.Checks["judge"] != "ok" || healthy.Checks["state"] != "ok" || healthy.Checks["audit"] != "ok" ||
		healthy.LastCheckedAt == nil {
		t.Fatalf("healthy node: %+v", healthy.NodeStatus)
	}

	feedOff := a.node("feed off", startNode(t, func(c *gateway.Config) { c.Feed.Enabled = false }).srv.URL)
	if feedOff.Status != StatusOnline || feedOff.Feed != FeedDisabled {
		t.Fatalf("node without a feed: %+v", feedOff.NodeStatus)
	}

	// A feed behind a token: unauthorized until the node is given the token.
	guarded := startNode(t, func(c *gateway.Config) { c.Feed.Token = "s3cret" })
	locked := a.node("guarded", guarded.srv.URL)
	if locked.Status != StatusOnline || locked.Feed != FeedUnauthorized {
		t.Fatalf("node with a token we do not have: %+v", locked.NodeStatus)
	}
	var unlocked nodeView
	a.call("PATCH", "/api/v1/nodes/"+locked.ID, `{"token": "s3cret"}`, 200, &unlocked)
	if unlocked.Feed != FeedEnabled || !unlocked.HasToken {
		t.Fatalf("after setting the token: %+v", unlocked)
	}

	// A gateway whose state store is down answers 503 on /readyz.
	cfg := gateway.DefaultConfig()
	cfg.Feed.Enabled = true
	sick := serveNode(t, gateway.New(cfg, judge.None{}, downStore{state.NewMemory()}, audit.Discard{}, gateway.NewMetrics()))
	degraded := a.node("degraded", sick.srv.URL)
	if degraded.Status != StatusDegraded || !strings.HasPrefix(degraded.StatusDetail, "state: ") || degraded.Checks["judge"] != "ok" {
		t.Fatalf("degraded node: %+v", degraded.NodeStatus)
	}

	gone := httptest.NewServer(http.NotFoundHandler())
	goneURL := gone.URL
	gone.Close()
	offline := a.node("offline", goneURL)
	if offline.Status != StatusOffline || offline.Feed != FeedUnknown || offline.Checks != nil ||
		!strings.HasPrefix(offline.StatusDetail, "Not reachable: ") || strings.Contains(offline.StatusDetail, "http://") {
		t.Fatalf("offline node: %+v", offline.NodeStatus)
	}

	// Something that answers, but is not a gateway.
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	defer web.Close()
	stranger := a.node("stranger", web.URL)
	if stranger.Status != StatusOffline || !strings.Contains(stranger.StatusDetail, "Not an AgentGate gateway") {
		t.Fatalf("non-gateway: %+v", stranger.NodeStatus)
	}
	other := httptest.NewServer(http.NotFoundHandler())
	defer other.Close()
	if n := a.node("404", other.URL); n.Status != StatusOffline || !strings.Contains(n.StatusDetail, "HTTP 404") {
		t.Fatalf("404 server: %+v", n.NodeStatus)
	}

	var list struct{ Nodes []nodeView }
	a.call("GET", "/api/v1/nodes", nil, 200, &list)
	if len(list.Nodes) != 7 || list.Nodes[0].Name != "healthy" || list.Nodes[0].Status != StatusOnline {
		t.Fatalf("got %+v", list.Nodes)
	}
}

func TestProbeDoesNotFollowRedirects(t *testing.T) {
	var sawToken bool
	target := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		sawToken = sawToken || r.Header.Get("Authorization") != ""
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusFound)
	}))
	defer redirector.Close()

	a, _ := newAPI(t, Options{})
	var n nodeView
	a.call("POST", "/api/v1/nodes", map[string]string{"name": "r", "url": redirector.URL, "deployment": "local", "token": "tok"}, 201, &n)
	if n.Status != StatusOffline || !strings.Contains(n.StatusDetail, "HTTP 302") || sawToken {
		t.Fatalf("status %+v, token forwarded: %v", n.NodeStatus, sawToken)
	}
}

func TestListingNodesRefreshesStaleStatus(t *testing.T) {
	a, s := newAPI(t, Options{})
	node := startNode(t, nil)
	n := a.node("node", node.srv.URL)

	node.down()
	// Still fresh: listing does not probe again.
	var list struct{ Nodes []nodeView }
	a.call("GET", "/api/v1/nodes", nil, 200, &list)
	if list.Nodes[0].Status != StatusOnline {
		t.Fatalf("a fresh status was re-probed: %+v", list.Nodes[0].NodeStatus)
	}
	// Stale: listing probes, returns what it found, and stores it.
	old := time.Now().Add(-time.Minute)
	stale := n.NodeStatus
	stale.LastCheckedAt = &old
	ok(t, s.store.SetNodeStatus(ctx, n.ID, stale))
	a.call("GET", "/api/v1/nodes", nil, 200, &list)
	if got := list.Nodes[0]; got.Status != StatusOffline || !got.LastCheckedAt.After(old) {
		t.Fatalf("a stale status was not refreshed: %+v", got.NodeStatus)
	}
	var got nodeView
	a.call("GET", "/api/v1/nodes/"+n.ID, nil, 200, &got)
	if got.Status != StatusOffline {
		t.Fatalf("the refreshed status was not stored: %+v", got.NodeStatus)
	}

	node.up()
	a.call("POST", "/api/v1/nodes/"+n.ID+"/check", nil, 200, &got)
	if got.Status != StatusOnline || got.Feed != FeedEnabled {
		t.Fatalf("check now: %+v", got.NodeStatus)
	}
}

func TestActivityHistory(t *testing.T) {
	a, _ := newAPI(t, Options{})
	east, west := startNode(t, nil), startNode(t, nil)
	e, w := a.node("east", east.srv.URL), a.node("west", west.srv.URL)
	a.node("no feed", startNode(t, func(c *gateway.Config) { c.Feed.Enabled = false }).srv.URL)
	dead := a.node("dead", "http://127.0.0.1:1")

	var ids []string // in the order the decisions were made
	for i := 0; i < 3; i++ {
		ids = append(ids, east.decide("reporting-agent", "execute_sql", safeSQL))
		time.Sleep(2 * time.Millisecond) // distinct timestamps across nodes
		ids = append(ids, west.decide("reporting-agent", "execute_sql", dropSQL))
		time.Sleep(2 * time.Millisecond)
	}
	ids = append(ids, west.decide("intruder", "read_file", `{"path": "/etc/passwd"}`))

	var page struct {
		Decisions []Decision
		Sources   []Source
	}
	a.call("GET", "/api/v1/activity", nil, 200, &page)
	if len(page.Decisions) != 7 {
		t.Fatalf("%d decisions, want 7", len(page.Decisions))
	}
	for i, d := range page.Decisions { // merged across nodes, newest first
		if want := ids[len(ids)-1-i]; d.EventID != want {
			t.Fatalf("decision %d is %s, want %s", i, d.EventID, want)
		}
	}
	if d := page.Decisions[0]; d.NodeID != w.ID || d.NodeName != "west" || d.AgentID != "intruder" || d.Verdict != "block" ||
		d.Policy != "unknown_agent" || d.Reasoning == "" || d.Tier != 1 || len(d.Arguments) == 0 {
		t.Fatalf("got %+v", d)
	}
	if d := page.Decisions[2]; d.NodeID != e.ID || d.NodeName != "east" || d.Verdict != "allow" {
		t.Fatalf("got %+v", d)
	}
	// An unreachable node is reported, not turned into an error. The node
	// known to have no feed is not asked at all.
	want := []Source{{e.ID, "east", SourceConnected, ""}, {w.ID, "west", SourceConnected, ""}}
	if len(page.Sources) != 3 || page.Sources[0] != want[0] || page.Sources[1] != want[1] {
		t.Fatalf("sources %+v", page.Sources)
	}
	if s := page.Sources[2]; s.NodeID != dead.ID || s.State != SourceUnavailable || s.Error == "" {
		t.Fatalf("dead node: %+v", s)
	}

	for query, n := range map[string]int{
		"?verdict=block": 4, "?verdict=allow": 3, "?agent=intruder": 1, "?tool=execute_sql": 6, "?limit=2": 2,
		"?node_id=" + e.ID: 3, "?node_id=" + w.ID + "&agent=reporting-agent": 3, "?since=2999-01-01T00:00:00Z": 0,
	} {
		a.call("GET", "/api/v1/activity"+query, nil, 200, &page)
		if len(page.Decisions) != n {
			t.Errorf("%s: %d decisions, want %d", query, len(page.Decisions), n)
		}
	}
	a.call("GET", "/api/v1/activity?limit=2", nil, 200, &page)
	if page.Decisions[0].EventID != ids[6] || page.Decisions[1].EventID != ids[5] {
		t.Fatalf("limit must keep the newest across nodes: %+v", page.Decisions)
	}
	if _, raw := a.do("GET", "/api/v1/activity?agent=nobody", nil); !strings.Contains(string(raw), `"decisions":[]`) {
		t.Fatalf("no matches must be []: %s", raw)
	}
	for _, bad := range []string{"?verdict=maybe", "?limit=0", "?since=yesterday"} {
		a.fail("GET", "/api/v1/activity"+bad, nil, 400, "bad_request")
	}
	a.fail("GET", "/api/v1/activity?node_id=nope", nil, 404, "not_found")

	// Asking for a node whose feed is off explains why there is nothing.
	var list struct{ Nodes []nodeView }
	a.call("GET", "/api/v1/nodes", nil, 200, &list)
	a.call("GET", "/api/v1/activity?node_id="+list.Nodes[2].ID, nil, 200, &page)
	if len(page.Sources) != 1 || page.Sources[0].State != SourceUnavailable || !strings.Contains(page.Sources[0].Error, "AGENTGATE_DECISION_FEED") {
		t.Fatalf("got %+v", page.Sources)
	}
}

func TestActivityHistoryUsesTheNodeToken(t *testing.T) {
	a, _ := newAPI(t, Options{})
	guarded := startNode(t, func(c *gateway.Config) { c.Feed.Token = "s3cret" })
	guarded.decide("reporting-agent", "execute_sql", safeSQL)
	var n nodeView
	a.call("POST", "/api/v1/nodes", map[string]string{"name": "g", "url": guarded.srv.URL, "deployment": "local", "token": "wrong"}, 201, &n)

	var page struct {
		Decisions []Decision
		Sources   []Source
	}
	a.call("GET", "/api/v1/activity", nil, 200, &page)
	if len(page.Decisions) != 0 || page.Sources[0].State != SourceUnavailable || !strings.Contains(page.Sources[0].Error, "token") {
		t.Fatalf("with the wrong token: %+v", page)
	}
	a.call("PATCH", "/api/v1/nodes/"+n.ID, `{"token": "s3cret"}`, 200, nil)
	a.call("GET", "/api/v1/activity", nil, 200, &page)
	if len(page.Decisions) != 1 || page.Sources[0].State != SourceConnected {
		t.Fatalf("with the right token: %+v", page)
	}
}

func TestActivityStream(t *testing.T) {
	fastRelay(t)
	a, _ := newAPI(t, Options{})
	node := startNode(t, func(c *gateway.Config) { c.Feed.Token = "s3cret" })
	var n nodeView
	a.call("POST", "/api/v1/nodes", map[string]string{"name": "edge", "url": node.srv.URL, "deployment": "local", "token": "s3cret"}, 201, &n)
	node.decide("reporting-agent", "execute_sql", safeSQL) // before the stream: history, not replayed

	stream := a.stream("/api/v1/activity/stream", nil)
	if s := nextSource(t, stream); s != (Source{n.ID, "edge", SourceConnected, ""}) {
		t.Fatalf("first event: %+v", s)
	}
	blocked := node.decide("reporting-agent", "execute_sql", dropSQL)
	id, d := nextDecision(t, stream)
	if id != n.ID+":"+blocked || d.EventID != blocked || d.NodeID != n.ID || d.NodeName != "edge" ||
		d.Verdict != "block" || d.AgentID != "reporting-agent" || d.ToolName != "execute_sql" || d.Reasoning == "" {
		t.Fatalf("id %s, decision %+v", id, d)
	}

	// The node goes away: first "reconnecting", then "unavailable" once a
	// retry fails too. Decisions made meanwhile are not lost.
	node.down()
	if s := nextSource(t, stream); s.State != SourceReconnecting || s.Error == "" {
		t.Fatalf("after the drop: %+v", s)
	}
	if s := nextSource(t, stream); s.State != SourceUnavailable {
		t.Fatalf("after a failed retry: %+v", s)
	}
	missed := []string{
		node.decide("reporting-agent", "execute_sql", safeSQL),
		node.decide("intruder", "read_file", `{"path": "/etc/passwd"}`),
	}
	node.up()
	if s := nextSource(t, stream); s.State != SourceConnected {
		t.Fatalf("after recovery: %+v", s)
	}
	for _, want := range missed { // resumed after the last event relayed, in order
		if id, _ := nextDecision(t, stream); id != n.ID+":"+want {
			t.Fatalf("got %s, want %s", id, want)
		}
	}
	live := node.decide("reporting-agent", "execute_sql", safeSQL)
	if id, _ := nextDecision(t, stream); id != n.ID+":"+live {
		t.Fatalf("got %s, want the live decision %s", id, live)
	}
}

func TestActivityStreamHonoursLastEventID(t *testing.T) {
	a, _ := newAPI(t, Options{})
	node, other := startNode(t, nil), startNode(t, nil)
	n, o := a.node("edge", node.srv.URL), a.node("other", other.srv.URL)
	first := node.decide("reporting-agent", "execute_sql", safeSQL)
	second := node.decide("reporting-agent", "execute_sql", dropSQL)
	other.decide("reporting-agent", "execute_sql", safeSQL)

	// A browser that last saw `first` from this node gets what followed on
	// that node, and nothing old from the other.
	stream := a.stream("/api/v1/activity/stream", http.Header{"Last-Event-ID": {n.ID + ":" + first}})
	sources := map[string]string{}
	var replayed string
	for len(sources) < 2 || replayed == "" {
		switch ev := nextEvent(t, stream); ev.event {
		case "source":
			sources[ev.data] = ev.data
		case "decision":
			if replayed != "" {
				t.Fatalf("unexpected second decision %s", ev.id)
			}
			replayed = ev.id
		}
	}
	if replayed != n.ID+":"+second {
		t.Fatalf("replayed %s, want %s", replayed, second)
	}

	// One node only.
	only := a.stream("/api/v1/activity/stream?node_id="+o.ID, nil)
	if s := nextSource(t, only); s.NodeID != o.ID || s.State != SourceConnected {
		t.Fatalf("got %+v", s)
	}
	node.decide("reporting-agent", "execute_sql", safeSQL)
	want := other.decide("reporting-agent", "execute_sql", safeSQL)
	if id, _ := nextDecision(t, only); id != o.ID+":"+want {
		t.Fatalf("got %s: a decision from the other node leaked into a one-node stream", id)
	}
	a.fail("GET", "/api/v1/activity/stream?node_id=nope", nil, 404, "not_found")
}

func TestActivityStreamReportsANodeWithoutFeed(t *testing.T) {
	fastRelay(t)
	a, _ := newAPI(t, Options{})
	n := a.node("quiet", startNode(t, func(c *gateway.Config) { c.Feed.Enabled = false }).srv.URL)
	s := nextSource(t, a.stream("/api/v1/activity/stream?node_id="+n.ID, nil))
	if s.State != SourceUnavailable || !strings.Contains(s.Error, "AGENTGATE_DECISION_FEED") {
		t.Fatalf("got %+v", s)
	}
}

func TestActivityStreamEndsOnShutdownAndHeartbeats(t *testing.T) {
	old := relayHeartbeat
	relayHeartbeat = 20 * time.Millisecond
	t.Cleanup(func() { relayHeartbeat = old })
	a, s := newAPI(t, Options{})
	a.node("edge", startNode(t, nil).srv.URL)

	// Raw read: the helper drops comments, and the heartbeat is one.
	req, _ := http.NewRequest("GET", a.base+"/api/v1/activity/stream", nil)
	resp, err := http.DefaultClient.Do(req)
	ok(t, err)
	defer resp.Body.Close()
	if resp.Header.Get("Cache-Control") != "no-cache" || resp.Header.Get("X-Accel-Buffering") != "no" {
		t.Fatalf("headers %v", resp.Header)
	}
	buf := make([]byte, 4096)
	var seen strings.Builder
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(seen.String(), ": ping") {
		if time.Now().After(deadline) {
			t.Fatalf("no heartbeat in %q", seen.String())
		}
		n, err := resp.Body.Read(buf)
		ok(t, err)
		seen.Write(buf[:n])
	}

	s.CloseStreams()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if _, err := resp.Body.Read(buf); err != nil {
				return
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the stream is still open after CloseStreams")
	}
}
