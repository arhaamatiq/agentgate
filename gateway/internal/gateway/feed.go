package gateway

// Live decision feed over HTTP: recent decisions as JSON and a Server-Sent
// Events stream. Read-only, and only registered when feed.enabled is set.

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/arhaamatiq/agentgate/gateway/internal/audit"
	"github.com/arhaamatiq/agentgate/gateway/internal/feed"
)

const defaultDecisionLimit = 100

// Proxies drop a silent connection, and the comment line also lets a reader
// notice a dead one. A variable so tests do not wait 15 s.
var streamHeartbeat = 15 * time.Second

const streamWriteTimeout = 10 * time.Second

func feedError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// feedAuth guards the feed with the configured bearer token, if any.
func (g *Gateway) feedAuth(next http.HandlerFunc) http.HandlerFunc {
	token := g.cfg.Feed.Token
	if token == "" {
		return next
	}
	return func(w http.ResponseWriter, r *http.Request) {
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			feedError(w, http.StatusUnauthorized, "the decision feed needs a valid bearer token")
			return
		}
		next(w, r)
	}
}

func (g *Gateway) handleDecisions(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Query()
	q := feed.Query{Agent: p.Get("agent"), Tool: p.Get("tool"), Verdict: p.Get("verdict"), Limit: defaultDecisionLimit}
	if q.Verdict != "" && q.Verdict != "allow" && q.Verdict != "block" && q.Verdict != "hold" {
		feedError(w, http.StatusBadRequest, "verdict must be allow, block or hold")
		return
	}
	if v := p.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			feedError(w, http.StatusBadRequest, "limit must be a positive integer")
			return
		}
		q.Limit = n
	}
	if v := p.Get("since"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			feedError(w, http.StatusBadRequest, "since must be an RFC 3339 time")
			return
		}
		q.Since = t
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"decisions": g.feed.Recent(q), "buffered": g.feed.Len(), "capacity": g.feed.Cap(),
	})
}

func writeDecision(w http.ResponseWriter, ev *audit.Event) error {
	b, err := json.Marshal(ev) // one line: JSON escapes newlines
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "id: %s\nevent: decision\ndata: %s\n\n", ev.EventID, b)
	return err
}

func (g *Gateway) handleDecisionStream(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		feedError(w, http.StatusInternalServerError, "streaming is not supported on this connection")
		return
	}
	sub, backlog, err := g.feed.Subscribe(r.Header.Get("Last-Event-ID"))
	if err != nil {
		if errors.Is(err, feed.ErrTooManySubscribers) {
			w.Header().Set("Retry-After", "5")
		}
		feedError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	defer sub.Close()

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("X-Accel-Buffering", "no") // nginx would otherwise hold events back
	w.WriteHeader(http.StatusOK)

	// A client that stops reading must not pin this goroutine: every write
	// gets a deadline. Unsupported on some wrapped writers, which is fine.
	rc := http.NewResponseController(w)
	send := func(write func() error) bool {
		_ = rc.SetWriteDeadline(time.Now().Add(streamWriteTimeout))
		if write() != nil {
			return false
		}
		fl.Flush()
		return true
	}
	// Flushing even an empty backlog sends the headers now, not with the first decision.
	if !send(func() error {
		for _, ev := range backlog {
			if err := writeDecision(w, ev); err != nil {
				return err
			}
		}
		return nil
	}) {
		return
	}

	ping := time.NewTicker(streamHeartbeat)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case ev, open := <-sub.C:
			// Closed: this reader fell behind or the gateway is shutting down.
			// Either way the client reconnects and resumes from the buffer.
			if !open || !send(func() error { return writeDecision(w, ev) }) {
				return
			}
		case <-ping.C:
			if !send(func() error { _, err := fmt.Fprint(w, ": ping\n\n"); return err }) {
				return
			}
		}
	}
}
