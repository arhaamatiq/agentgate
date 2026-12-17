package cloud

// Shared test helpers: an API client, and real gateways to act as nodes.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/arhaamatiq/agentgate/gateway/internal/audit"
	"github.com/arhaamatiq/agentgate/gateway/internal/gateway"
	"github.com/arhaamatiq/agentgate/gateway/internal/judge"
	"github.com/arhaamatiq/agentgate/gateway/internal/rules"
	"github.com/arhaamatiq/agentgate/gateway/internal/state"
)

// api is a client for one test server.
type api struct {
	t     *testing.T
	base  string
	token string
}

func newAPI(t *testing.T, opts Options) (api, *Server) {
	t.Helper()
	s := NewServer(NewMemoryStore(), opts)
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(func() {
		s.CloseStreams() // or Close would wait for open streams
		srv.Close()
	})
	return api{t: t, base: srv.URL}, s
}

func (a api) do(method, path string, body any) (int, []byte) {
	a.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			a.t.Fatal(err)
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, a.base+path, rd)
	if err != nil {
		a.t.Fatal(err)
	}
	if a.token != "" {
		req.Header.Set("Authorization", "Bearer "+a.token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

// call requires the given status and decodes the body into out (if not nil).
func (a api) call(method, path string, body any, want int, out any) {
	a.t.Helper()
	status, raw := a.do(method, path, body)
	if status != want {
		a.t.Fatalf("%s %s: status %d, want %d: %s", method, path, status, want, raw)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			a.t.Fatalf("%s %s: %v in %s", method, path, err, raw)
		}
	}
}

type errorBody struct {
	Error struct {
		Code    string            `json:"code"`
		Message string            `json:"message"`
		Fields  map[string]string `json:"fields"`
	} `json:"error"`
}

// fail requires an error response with the given status and code and
// returns its field messages.
func (a api) fail(method, path string, body any, status int, code string) map[string]string {
	a.t.Helper()
	var e errorBody
	a.call(method, path, body, status, &e)
	if e.Error.Code != code || e.Error.Message == "" {
		a.t.Fatalf("%s %s: error %+v, want code %q and a message", method, path, e.Error, code)
	}
	return e.Error.Fields
}

func ptr(s string) *string { return &s }

// project, policy, node and agent create one record through the API.
func (a api) project(name string) Project {
	a.t.Helper()
	var p Project
	a.call("POST", "/api/v1/projects", ProjectInput{Name: name}, 201, &p)
	return p
}

func (a api) policy(in PolicyInput) Policy {
	a.t.Helper()
	var p Policy
	a.call("POST", "/api/v1/policies", in, 201, &p)
	return p
}

func (a api) node(name, url string) nodeView {
	a.t.Helper()
	var n nodeView
	a.call("POST", "/api/v1/nodes", map[string]string{"name": name, "url": url, "deployment": DeploymentLocal}, 201, &n)
	return n
}

func (a api) agent(in AgentInput) Agent {
	a.t.Helper()
	var ag Agent
	a.call("POST", "/api/v1/agents", in, 201, &ag)
	return ag
}

// nodeView is a node as the API returns it (Node itself has no has_token field).
type nodeView struct {
	Node
	HasToken bool `json:"has_token"`
}

// gatewayAgent is an agent input that is valid for a gateway node.
func gatewayAgent(projectID, agentID string) AgentInput {
	return AgentInput{ProjectID: projectID, Name: agentID, AgentID: agentID, Task: "Produce the weekly sales report.",
		Framework: FrameworkAgentFramework, Enforcement: EnforcementGateway, Deployment: ptr(DeploymentLocal)}
}

// ---------------------------------------------------------------- gateways

// testNode is a real gateway behind an HTTP server whose handler can be
// swapped, to simulate an outage without losing the gateway's buffer.
type testNode struct {
	gw      *gateway.Gateway
	srv     *httptest.Server
	handler atomic.Pointer[http.Handler]
}

func (n *testNode) set(h http.Handler) { n.handler.Store(&h) }

// down makes every request fail and drops the open connections.
func (n *testNode) down() {
	n.set(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	n.srv.CloseClientConnections()
}

func (n *testNode) up() { n.set(n.gw.Handler()) }

// decide makes one real decision on the node and returns its id.
func (n *testNode) decide(agent, tool, args string) string {
	return n.gw.Decide(context.Background(), &gateway.CheckRequest{
		AgentID: agent, ToolName: tool, Arguments: json.RawMessage(args)}).DecisionID
}

const (
	safeSQL = `{"query": "SELECT region, SUM(total) FROM sales GROUP BY region"}`
	dropSQL = `{"query": "DROP TABLE sales"}`
)

// startNode runs a gateway with the reporting-agent policy. edit may change
// its config; the decision feed is on unless edit turns it off.
func startNode(t *testing.T, edit func(*gateway.Config)) *testNode {
	t.Helper()
	cfg := gateway.DefaultConfig()
	cfg.Feed.Enabled = true
	cfg.Agents = map[string]gateway.AgentPolicy{"reporting-agent": {Scope: rules.Scope{
		Task: "weekly sales report", AllowedOperations: []string{"read"}, AllowedResources: []string{"sales"}}}}
	if edit != nil {
		edit(cfg)
	}
	return serveNode(t, gateway.New(cfg, judge.None{}, state.NewMemory(), audit.Discard{}, gateway.NewMetrics()))
}

func serveNode(t *testing.T, gw *gateway.Gateway) *testNode {
	t.Helper()
	n := &testNode{gw: gw}
	n.up()
	n.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		(*n.handler.Load()).ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		gw.CloseStreams()
		n.srv.Close()
	})
	return n
}

// ------------------------------------------------------------------ streams

type sseEvent struct{ id, event, data string }

// stream opens an SSE request and returns its events (comments skipped).
func (a api) stream(path string, header http.Header) <-chan sseEvent {
	a.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	a.t.Cleanup(cancel)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, a.base+path, nil)
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	a.t.Cleanup(func() { resp.Body.Close() })
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" {
		a.t.Fatalf("stream %s: status %d, content type %q", path, resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	out := make(chan sseEvent, 256)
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

func nextEvent(t *testing.T, ch <-chan sseEvent) sseEvent {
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

// nextSource and nextDecision require the next event to be of that kind.
func nextSource(t *testing.T, ch <-chan sseEvent) Source {
	t.Helper()
	ev := nextEvent(t, ch)
	var s Source
	if ev.event != "source" || json.Unmarshal([]byte(ev.data), &s) != nil {
		t.Fatalf("got %+v, want a source event", ev)
	}
	return s
}

func nextDecision(t *testing.T, ch <-chan sseEvent) (string, Decision) {
	t.Helper()
	ev := nextEvent(t, ch)
	var d Decision
	if ev.event != "decision" || json.Unmarshal([]byte(ev.data), &d) != nil {
		t.Fatalf("got %+v, want a decision event", ev)
	}
	return ev.id, d
}

// fastRelay shortens the relay's timings for a test.
func fastRelay(t *testing.T) {
	t.Helper()
	oldBackoff, oldMax := relayBackoff, relayBackoffMax
	relayBackoff, relayBackoffMax = 20*time.Millisecond, 40*time.Millisecond
	t.Cleanup(func() { relayBackoff, relayBackoffMax = oldBackoff, oldMax })
}
