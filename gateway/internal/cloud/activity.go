package cloud

// Activity: what the nodes decided. This service keeps no decisions of its
// own. History is read from the nodes' decision feeds on request, and the
// live stream relays their Server-Sent Events, so the browser only ever
// talks to this service and a node's token never leaves it.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/arhaamatiq/agentgate/gateway/internal/audit"
)

// Decision is a gateway decision plus the node it came from.
type Decision struct {
	audit.Event
	NodeID   string `json:"node_id"`
	NodeName string `json:"node_name"`
}

const (
	SourceConnected    = "connected"
	SourceReconnecting = "reconnecting"
	SourceUnavailable  = "unavailable"
)

// Source is the state of one node's feed as seen from here.
type Source struct {
	NodeID   string `json:"node_id"`
	NodeName string `json:"node_name"`
	State    string `json:"state"`
	Error    string `json:"error,omitempty"`
}

const (
	defaultActivityLimit = 100
	maxActivityLimit     = 1000
	// maxEventLine bounds one SSE line from a node. The gateway accepts MCP
	// bodies up to 4 MiB, and a decision carries its arguments.
	maxEventLine = 8 << 20
)

// Variables so tests do not wait for production timings.
var (
	relayHeartbeat = 15 * time.Second
	// relayBackoff is the first wait before reconnecting to a node; it
	// doubles up to relayBackoffMax.
	relayBackoff    = time.Second
	relayBackoffMax = 15 * time.Second
	// relayIdle is how long a node's stream may be silent (it sends a
	// heartbeat every 15 s) before it is considered dead.
	relayIdle = 45 * time.Second
)

// activityNodes are the nodes whose feed is worth asking: the one named, or
// every node not known to have its feed turned off.
func (s *Server) activityNodes(ctx context.Context, nodeID string) ([]Node, error) {
	if nodeID != "" {
		n, err := s.store.Node(ctx, nodeID)
		return []Node{n}, named(err, "node")
	}
	all, err := s.store.Nodes(ctx)
	if err != nil {
		return nil, err
	}
	nodes := []Node{}
	for _, n := range all {
		if n.Feed != FeedDisabled {
			nodes = append(nodes, n)
		}
	}
	return nodes, nil
}

// feedFailure explains a non-200 answer from a node's feed.
func feedFailure(status int) string {
	switch status {
	case http.StatusNotFound:
		return "the decision feed is turned off on this node (set AGENTGATE_DECISION_FEED=true on the gateway)"
	case http.StatusUnauthorized:
		return "the node rejected the feed token"
	case http.StatusServiceUnavailable:
		return "the node's decision feed is busy or shutting down"
	}
	return fmt.Sprintf("the node answered HTTP %d", status)
}

// --------------------------------------------------------------- history

func (s *Server) getActivity(r *http.Request) (int, any, error) {
	q := r.URL.Query()
	limit := defaultActivityLimit
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return 0, nil, badRequest("limit must be a positive integer")
		}
		limit = min(n, maxActivityLimit)
	}
	if v := q.Get("verdict"); v != "" && v != "allow" && v != "block" && v != "hold" {
		return 0, nil, badRequest("verdict must be allow, block or hold")
	}
	if v := q.Get("since"); v != "" {
		if _, err := time.Parse(time.RFC3339, v); err != nil {
			return 0, nil, badRequest("since must be an RFC 3339 time")
		}
	}
	nodes, err := s.activityNodes(r.Context(), q.Get("node_id"))
	if err != nil {
		return 0, nil, err
	}

	// The same filters, applied by each node to its own buffer.
	forward := url.Values{"limit": {strconv.Itoa(limit)}}
	for _, k := range []string{"agent", "tool", "verdict", "since"} {
		if v := q.Get(k); v != "" {
			forward.Set(k, v)
		}
	}
	sources := make([]Source, len(nodes))
	perNode := make([][]Decision, len(nodes))
	var wg sync.WaitGroup
	for i, n := range nodes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sources[i] = Source{NodeID: n.ID, NodeName: n.Name, State: SourceConnected}
			decisions, err := s.nodeDecisions(r.Context(), n, forward)
			if err != nil {
				sources[i].State, sources[i].Error = SourceUnavailable, err.Error()
			}
			perNode[i] = decisions
		}()
	}
	wg.Wait()

	decisions := []Decision{}
	for _, d := range perNode {
		decisions = append(decisions, d...)
	}
	// Newest first across nodes. Each node's list is already in that order;
	// a stable sort keeps it for equal timestamps.
	sort.SliceStable(decisions, func(i, j int) bool { return eventTime(decisions[i]).After(eventTime(decisions[j])) })
	if len(decisions) > limit {
		decisions = decisions[:limit]
	}
	return http.StatusOK, map[string]any{"decisions": decisions, "sources": sources}, nil
}

func eventTime(d Decision) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, d.TS)
	return t
}

func (s *Server) nodeDecisions(ctx context.Context, n Node, query url.Values) ([]Decision, error) {
	status, body, err := s.nodeGet(ctx, n, "/v1/decisions?"+query.Encode())
	if err != nil {
		return nil, errors.New(reason(err))
	}
	if status != http.StatusOK {
		return nil, errors.New(feedFailure(status))
	}
	var page struct {
		Decisions []audit.Event `json:"decisions"`
	}
	if err := json.Unmarshal(body, &page); err != nil {
		return nil, errors.New("the node's answer was not a decision list")
	}
	out := make([]Decision, len(page.Decisions))
	for i, ev := range page.Decisions {
		out[i] = Decision{ev, n.ID, n.Name}
	}
	return out, nil
}

// ---------------------------------------------------------------- stream

// frame renders one Server-Sent Event.
func frame(event, id string, data any) []byte {
	b, _ := json.Marshal(data) // one line: JSON escapes newlines
	if id != "" {
		return []byte(fmt.Sprintf("id: %s\nevent: %s\ndata: %s\n\n", id, event, b))
	}
	return []byte(fmt.Sprintf("event: %s\ndata: %s\n\n", event, b))
}

// streamActivity relays the nodes' decision streams to one browser. Each
// browser gets its own upstream connections, which end with the request.
func (s *Server) streamActivity(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := s.streamContext(r)
	var relays sync.WaitGroup
	defer func() { // no relay outlives its request
		cancel()
		relays.Wait()
	}()
	nodes, err := s.activityNodes(ctx, r.URL.Query().Get("node_id"))
	if err != nil {
		writeError(w, r, err)
		return
	}
	fl, ok := w.(http.Flusher)
	if !ok {
		writeError(w, r, errors.New("streaming is not supported on this connection"))
		return
	}
	// The browser resumes with the id of the last event it saw, which names
	// the node it came from.
	resumeNode, resumeEvent, _ := strings.Cut(r.Header.Get("Last-Event-ID"), ":")

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("X-Accel-Buffering", "no") // nginx would otherwise hold events back
	w.WriteHeader(http.StatusOK)

	// One writer. A browser that stops reading must not pin it, so every
	// write has a deadline; the relays then stall, and each node drops this
	// service as a slow reader rather than buffering for it.
	rc := http.NewResponseController(w)
	send := func(b []byte) bool {
		_ = rc.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := w.Write(b); err != nil {
			return false
		}
		fl.Flush()
		return true
	}
	if !send([]byte(": connected\n\n")) { // headers reach the browser now
		return
	}

	frames := make(chan []byte, 64)
	emit := func(event, id string, data any) {
		select {
		case frames <- frame(event, id, data):
		case <-ctx.Done():
		}
	}
	for _, n := range nodes {
		last := ""
		if n.ID == resumeNode {
			last = resumeEvent
		}
		relays.Add(1)
		go func() {
			defer relays.Done()
			s.relay(ctx, n, last, emit)
		}()
	}

	ping := time.NewTicker(relayHeartbeat)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case b := <-frames:
			if !send(b) {
				return
			}
		case <-ping.C:
			if !send([]byte(": ping\n\n")) {
				return
			}
		}
	}
}

// relay follows one node's stream until ctx ends, reconnecting with backoff
// and resuming after the last event it relayed. It reports a "source" event
// whenever the node's state changes: connected, reconnecting right after a
// working stream drops, unavailable when it cannot be reached.
func (s *Server) relay(ctx context.Context, n Node, last string, emit func(event, id string, data any)) {
	var reported Source
	report := func(state, msg string) {
		src := Source{NodeID: n.ID, NodeName: n.Name, State: state, Error: msg}
		if src != reported {
			reported = src
			emit("source", "", src)
		}
	}
	wait := relayBackoff
	for ctx.Err() == nil {
		opened := false
		err := s.follow(ctx, n, &last, func() {
			opened = true
			wait = relayBackoff
			report(SourceConnected, "")
		}, func(ev audit.Event) {
			emit("decision", n.ID+":"+ev.EventID, Decision{ev, n.ID, n.Name})
		})
		if ctx.Err() != nil {
			return
		}
		if opened {
			report(SourceReconnecting, err.Error())
		} else {
			report(SourceUnavailable, err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(wait*2, relayBackoffMax)
	}
}

// follow opens one connection to a node's decision stream and delivers its
// events until the connection ends. It always returns a non-nil error
// saying why it ended. *last is the id to resume after and is advanced as
// events arrive.
func (s *Server) follow(ctx context.Context, n Node, last *string, onOpen func(), onDecision func(audit.Event)) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Bounds the wait for headers, then every gap between lines.
	idle := time.AfterFunc(probeTimeout, cancel)
	defer idle.Stop()
	timedOut := func(err error) error {
		if ctx.Err() != nil {
			return errors.New("the node stopped answering")
		}
		return errors.New(reason(err))
	}

	req, err := nodeRequest(ctx, n, "/v1/decisions/stream")
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	if *last != "" {
		req.Header.Set("Last-Event-ID", *last)
	}
	resp, err := s.nodes.Do(req)
	if err != nil {
		return timedOut(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New(feedFailure(resp.StatusCode))
	}
	idle.Reset(relayIdle)
	onOpen()

	var id, event, data string
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64<<10), maxEventLine)
	for sc.Scan() {
		idle.Reset(relayIdle)
		line := sc.Text()
		switch {
		case line == "": // end of one event
			var ev audit.Event
			if event == "decision" && json.Unmarshal([]byte(data), &ev) == nil {
				*last = id
				onDecision(ev)
			}
			id, event, data = "", "", ""
		case strings.HasPrefix(line, ":"): // comment: the heartbeat
		case strings.HasPrefix(line, "id:"):
			id = strings.TrimPrefix(line[3:], " ")
		case strings.HasPrefix(line, "event:"):
			event = strings.TrimPrefix(line[6:], " ")
		case strings.HasPrefix(line, "data:"):
			data = strings.TrimPrefix(line[5:], " ")
		}
	}
	if errors.Is(sc.Err(), bufio.ErrTooLong) {
		// Resuming after the last id would replay the same oversized event
		// forever. Skip ahead instead: this one decision is lost to the stream.
		*last = ""
		return errors.New("a decision was too large to relay")
	}
	if err := sc.Err(); err != nil {
		return timedOut(err)
	}
	return errors.New("the node closed the stream")
}
