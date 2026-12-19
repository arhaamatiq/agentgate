package cloud

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

const maxBody = 1 << 20

type Options struct {
	// AdminToken, if set, is required as a bearer token on every request
	// that changes something. Reads stay open.
	AdminToken string
	// WebDir, if set, is the built web app, served at / (see static.go).
	WebDir  string
	Version string
}

type Server struct {
	store    Store
	registry *Registry
	opts     Options
	nodes    *http.Client // for calls to nodes

	done    chan struct{} // closed by CloseStreams: ends open activity streams
	closing sync.Once
}

func NewServer(store Store, opts Options) *Server {
	return &Server{
		store: store, registry: DefaultRegistry(), opts: opts, done: make(chan struct{}),
		nodes: &http.Client{
			// A node URL is trusted to be the gateway itself. Following a
			// redirect could carry the node's token somewhere else.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// CloseStreams ends every open activity stream. Streaming connections never
// go idle, so http.Server.Shutdown would otherwise wait on them until its
// deadline. Register it with http.Server.RegisterOnShutdown.
func (s *Server) CloseStreams() { s.closing.Do(func() { close(s.done) }) }

// ------------------------------------------------------------------ errors

type apiError struct {
	status  int
	Code    string            `json:"code"`
	Message string            `json:"message"`
	Fields  map[string]string `json:"fields,omitempty"`
}

func (e *apiError) Error() string { return e.Message }

func badRequest(msg string) *apiError {
	return &apiError{http.StatusBadRequest, "bad_request", msg, nil}
}
func notFound(what string) *apiError {
	return &apiError{http.StatusNotFound, "not_found", what + " not found", nil}
}
func conflict(msg string) *apiError { return &apiError{http.StatusConflict, "conflict", msg, nil} }

// invalid is nil when there are no field errors, so it can be returned as is.
func invalid(f fieldErrors) error {
	if len(f) == 0 {
		return nil
	}
	return &apiError{http.StatusUnprocessableEntity, "validation_failed", "Some fields are not valid.", f}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, r *http.Request, err error) {
	var ae *apiError
	switch {
	case errors.As(err, &ae):
	case errors.Is(err, ErrNotFound):
		ae = notFound("resource")
	case errors.Is(err, ErrAgentIDTaken):
		ae = invalid(fieldErrors{"agent_id": "is already used by another agent"}).(*apiError)
	case errors.Is(err, ErrDangling):
		ae = conflict("a project, node or policy this agent refers to no longer exists")
	default:
		slog.Error("request failed", "method", r.Method, "path", r.URL.Path, "err", err)
		ae = &apiError{http.StatusInternalServerError, "internal", "internal error", nil}
	}
	writeJSON(w, ae.status, map[string]*apiError{"error": ae})
}

// ----------------------------------------------------------------- routing

// handler returns the status and body to send, or an error. A nil body with
// no error sends just the status.
type handler func(r *http.Request) (int, any, error)

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	route := func(pattern string, h handler) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, maxBody)
			status, body, err := h(r)
			switch {
			case err != nil:
				writeError(w, r, err)
			case body == nil:
				w.WriteHeader(status)
			default:
				writeJSON(w, status, body)
			}
		})
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })

	route("GET /api/v1/meta", s.getMeta)
	route("POST /api/v1/auth/check", func(*http.Request) (int, any, error) { return http.StatusNoContent, nil, nil })

	route("GET /api/v1/projects", s.listProjects)
	route("POST /api/v1/projects", s.postProject)
	route("GET /api/v1/projects/{id}", s.getProject)
	route("PATCH /api/v1/projects/{id}", s.patchProject)
	route("DELETE /api/v1/projects/{id}", s.deleteProject)

	route("GET /api/v1/agents", s.listAgents)
	route("POST /api/v1/agents", s.postAgent)
	route("POST /api/v1/agents/setup-preview", s.previewSetup)
	route("GET /api/v1/agents/{id}", s.getAgent)
	route("PATCH /api/v1/agents/{id}", s.patchAgent)
	route("DELETE /api/v1/agents/{id}", s.deleteAgent)
	route("GET /api/v1/agents/{id}/setup", s.getAgentSetup)
	route("PUT /api/v1/agents/{id}/categories", s.putAgentCategories)
	route("GET /api/v1/agents/{id}/qualifications", s.getAgentQualifications)
	route("POST /api/v1/agents/{id}/evidence", s.postAgentEvidence)

	route("GET /api/v1/approvals", s.listApprovals)
	route("POST /api/v1/approvals", s.postApproval)
	route("POST /api/v1/approvals/{id}/resolve", s.resolveApproval)
	route("POST /api/v1/approvals/{id}/redeliver", s.redeliverApproval)

	route("GET /api/v1/runs", s.listTaskRuns)
	route("POST /api/v1/runs", s.postTaskRun)
	route("GET /api/v1/runs/{id}", s.getTaskRun)

	route("GET /api/v1/policies", s.listPolicies)
	route("POST /api/v1/policies", s.postPolicy)
	route("GET /api/v1/policies/{id}", s.getPolicy)
	route("PATCH /api/v1/policies/{id}", s.patchPolicy)
	route("DELETE /api/v1/policies/{id}", s.deletePolicy)
	route("GET /api/v1/policies/{id}/yaml", s.getPolicyYAML)

	route("GET /api/v1/nodes", s.listNodes)
	route("POST /api/v1/nodes", s.postNode)
	route("GET /api/v1/nodes/{id}", s.getNode)
	route("PATCH /api/v1/nodes/{id}", s.patchNode)
	route("DELETE /api/v1/nodes/{id}", s.deleteNode)
	route("POST /api/v1/nodes/{id}/check", s.checkNode)
	route("GET /api/v1/nodes/{id}/policy", s.getNodePolicy)

	route("GET /api/v1/integrations", func(*http.Request) (int, any, error) { return http.StatusOK, s.registry, nil })

	route("GET /api/v1/activity", s.getActivity)
	mux.HandleFunc("GET /api/v1/activity/stream", s.streamActivity)

	// Anything else under /api/ is an API miss, never the web app's index page.
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { writeError(w, r, notFound("endpoint")) })
	if s.opts.WebDir != "" {
		mux.Handle("/", s.webApp())
	}
	return s.requireAdmin(mux)
}

// requireAdmin enforces the admin token on requests that change something.
// The setup preview is a POST only because it takes a body; it stores nothing.
func (s *Server) requireAdmin(next http.Handler) http.Handler {
	token := s.opts.AdminToken
	if token == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		read := r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions
		if !read && strings.HasPrefix(r.URL.Path, "/api/") && r.URL.Path != "/api/v1/agents/setup-preview" {
			got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
				w.Header().Set("WWW-Authenticate", "Bearer")
				writeError(w, r, &apiError{http.StatusUnauthorized, "unauthorized",
					"This workspace is read-only without the admin token.", nil})
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// decode reads a JSON request body into v.
func decode(r *http.Request, v any) error {
	b, err := io.ReadAll(r.Body)
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return badRequest("request body is larger than 1 MiB")
		}
		return badRequest("could not read the request body")
	}
	if err := json.Unmarshal(b, v); err != nil {
		return badRequest("request body is not valid JSON: " + err.Error())
	}
	return nil
}

// patch overlays the fields present in the request body onto current (the
// record's input form) and returns the result, so "absent" keeps a value
// and an explicit null clears it.
func patch[T any](r *http.Request, current T) (T, error) {
	var zero T
	var fields map[string]json.RawMessage
	if err := decode(r, &fields); err != nil {
		return zero, err
	}
	base, err := json.Marshal(current)
	if err != nil {
		return zero, err
	}
	merged := map[string]json.RawMessage{}
	if err := json.Unmarshal(base, &merged); err != nil {
		return zero, err
	}
	for k, v := range fields {
		merged[k] = v
	}
	b, err := json.Marshal(merged)
	if err != nil {
		return zero, err
	}
	var out T
	if err := json.Unmarshal(b, &out); err != nil {
		return zero, badRequest("request body has a field of the wrong type: " + err.Error())
	}
	return out, nil
}

// ------------------------------------------------------------------- meta

type operation struct {
	ID          string `json:"id"`
	Description string `json:"description"`
}

// policyOperations are the operation classes the rule engine infers for a
// call (docs/policies.md; what a broad one covers is rules.Subsumption).
var policyOperations = []operation{
	{"read", "Reading: SELECT queries, read_file, list_directory, GET requests."},
	{"write", "Changing data. Also covers config, send and export."},
	{"send", "Sending to a recipient: email, notifications, forwards."},
	{"export", "Moving data out: exports, uploads, syncs."},
	{"deploy", "Deploying, restarting, starting and stopping services."},
	{"config", "Changing configuration."},
	{"execute", "Running shell commands. Also covers deploy."},
	{"destructive", "DROP, TRUNCATE, GRANT and the like. Never implied by another operation."},
	{"http", "Outbound HTTP requests."},
}

func (s *Server) getMeta(r *http.Request) (int, any, error) {
	ws, err := s.store.Workspace(r.Context())
	if err != nil {
		return 0, nil, err
	}
	auth, store := "open", "memory"
	if s.opts.AdminToken != "" {
		auth = "token"
	}
	if _, ok := s.store.(*PostgresStore); ok {
		store = "postgres"
	}
	return http.StatusOK, map[string]any{
		"version": s.opts.Version, "auth": auth, "store": store, "workspace": ws,
		"policy_operations": policyOperations,
	}, nil
}

// probeTimeout bounds one call to a node.
const probeTimeout = 3 * time.Second

// streamContext is the request's context, also cancelled by CloseStreams.
func (s *Server) streamContext(r *http.Request) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(r.Context())
	go func() {
		select {
		case <-s.done:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}
