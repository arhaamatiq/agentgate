package cloud

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// staleAfter is how old a node's status may be before listing nodes checks
// it again.
const staleAfter = 15 * time.Second

// nodeRequest builds a GET to a node, with its feed token if it has one.
func nodeRequest(ctx context.Context, n Node, path string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, n.URL+path, nil)
	if err != nil {
		return nil, err
	}
	if n.Token != "" {
		req.Header.Set("Authorization", "Bearer "+n.Token)
	}
	return req, nil
}

// reason is a short, user-facing cause for a failed call to a node, without
// the URL (the user already knows which node it is).
func reason(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return "no answer within " + probeTimeout.String()
	}
	return err.Error()
}

// probe asks a node how it is: /readyz for health, then one read of the
// decision feed to learn whether Activity can show this node.
func (s *Server) probe(ctx context.Context, n Node) NodeStatus {
	t := now()
	st := NodeStatus{Status: StatusOffline, Feed: FeedUnknown, LastCheckedAt: &t}

	status, body, err := s.nodeGet(ctx, n, "/readyz")
	if err != nil {
		st.StatusDetail = "Not reachable: " + reason(err)
		return st
	}
	if status != http.StatusOK && status != http.StatusServiceUnavailable {
		st.StatusDetail = fmt.Sprintf("Not an AgentGate gateway: /readyz answered HTTP %d", status)
		return st
	}
	if json.Unmarshal(body, &st.Checks) != nil {
		st.Checks = nil
		st.StatusDetail = "Not an AgentGate gateway: /readyz did not report its dependency checks"
		return st
	}
	st.Status = StatusOnline
	if status == http.StatusServiceUnavailable {
		st.Status = StatusDegraded
	}
	// Say which dependency is failing. A down judge leaves the gateway online
	// (it blocks escalated calls), but the operator should still see it.
	var failing []string
	for name, v := range st.Checks {
		if v != "ok" {
			failing = append(failing, name+": "+v)
		}
	}
	sort.Strings(failing)
	st.StatusDetail = strings.Join(failing, "; ")

	switch status, _, err := s.nodeGet(ctx, n, "/v1/decisions?limit=1"); {
	case err != nil:
	case status == http.StatusOK:
		st.Feed = FeedEnabled
	case status == http.StatusNotFound:
		st.Feed = FeedDisabled
	case status == http.StatusUnauthorized:
		st.Feed = FeedUnauthorized
	}
	return st
}

// nodeGet makes one bounded GET to a node.
func (s *Server) nodeGet(ctx context.Context, n Node, path string) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	req, err := nodeRequest(ctx, n, path)
	if err != nil {
		return 0, nil, err
	}
	resp, err := s.nodes.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	return resp.StatusCode, body, err
}

// refresh re-probes, in place, the nodes whose status is stale. Listing
// nodes is what keeps their status current: there is no background poller
// to run, and nothing is probed while nobody is looking.
func (s *Server) refresh(ctx context.Context, nodes []Node) {
	var wg sync.WaitGroup
	for i := range nodes {
		n := &nodes[i]
		if n.LastCheckedAt != nil && time.Since(*n.LastCheckedAt) < staleAfter {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			n.NodeStatus = s.probe(ctx, *n)
			// The node may have been deleted meanwhile: nothing to record then.
			_ = s.store.SetNodeStatus(ctx, n.ID, n.NodeStatus)
		}()
	}
	wg.Wait()
}
