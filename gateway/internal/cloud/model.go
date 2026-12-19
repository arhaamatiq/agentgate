// Package cloud is the AgentGate Cloud management API: the control plane
// that records what should run where (projects, agents, policies, nodes) and
// shows what the gateways decided.
//
//	browser ──► agentgate-cloud ──► Postgres            (this package)
//	                  │
//	                  └──► nodes: AgentGate gateways    (/readyz, /v1/decisions[/stream])
//
// Management is deliberately separate from enforcement. A gateway never
// calls this service and keeps deciding when it is down; this service only
// reads from gateways. A workspace owns projects, policies and nodes, and a
// project owns agents. There is one workspace today, but every record
// carries its workspace so that more can be added without reshaping data.
package cloud

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

type Workspace struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"`
}

type Project struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	AgentCount  int       `json:"agent_count"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Agent is a persistent identity and its configuration. AgentID is the name
// the agent presents to the gateway (agent_id in /v1/check, the path segment
// in /mcp/{agent}); ID is this record's key.
type Agent struct {
	ID          string    `json:"id"`
	ProjectID   string    `json:"project_id"`
	Name        string    `json:"name"`
	AgentID     string    `json:"agent_id"`
	Task        string    `json:"task"`
	Framework   string    `json:"framework"`
	Enforcement string    `json:"enforcement"`
	Deployment  *string   `json:"deployment"`
	NodeID      *string   `json:"node_id"`
	PolicyID    *string   `json:"policy_id"`
	Model       string    `json:"model,omitempty"`
	PromptSHA   string    `json:"prompt_sha,omitempty"`
	ToolsSHA    string    `json:"tools_sha,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Policy is a reusable scope: the gateway's allowed/denied operations and
// resources (docs/policies.md), without the agent it applies to.
type Policy struct {
	ID                string    `json:"id"`
	Name              string    `json:"name"`
	Description       string    `json:"description"`
	AllowedOperations []string  `json:"allowed_operations"`
	AllowedResources  []string  `json:"allowed_resources"`
	DenyOperations    []string  `json:"deny_operations"`
	MaxRate           int       `json:"max_rate"` // calls per minute, 0 = no limit
	AgentCount        int       `json:"agent_count"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

const (
	StatusOnline   = "online"
	StatusDegraded = "degraded"
	StatusOffline  = "offline"
	StatusUnknown  = "unknown"

	FeedEnabled      = "enabled"
	FeedDisabled     = "disabled"
	FeedUnauthorized = "unauthorized"
	FeedUnknown      = "unknown"
)

// NodeStatus is what the last probe of a node found.
type NodeStatus struct {
	Status        string            `json:"status"`
	Feed          string            `json:"feed"`
	Checks        map[string]string `json:"checks,omitempty"` // the node's /readyz answer
	StatusDetail  string            `json:"status_detail"`
	LastCheckedAt *time.Time        `json:"last_checked_at"`
}

// Node is a registered gateway: execution infrastructure that this service
// observes but does not run.
type Node struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	URL        string `json:"url"`
	Deployment string `json:"deployment"`
	Token      string `json:"-"` // the node's feed token: write-only
	NodeStatus
	AgentCount int       `json:"agent_count"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// MarshalJSON adds has_token in place of the token itself.
func (n Node) MarshalJSON() ([]byte, error) {
	type plain Node
	return json.Marshal(struct {
		plain
		HasToken bool `json:"has_token"`
	}{plain(n), n.Token != ""})
}

// ------------------------------------------------------------------ inputs

type ProjectInput struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

type AgentInput struct {
	ProjectID   string  `json:"project_id"`
	Name        string  `json:"name"`
	AgentID     string  `json:"agent_id"`
	Task        string  `json:"task"`
	Framework   string  `json:"framework"`
	Enforcement string  `json:"enforcement"`
	Deployment  *string `json:"deployment"`
	NodeID      *string `json:"node_id"`
	PolicyID    *string `json:"policy_id"`
	Model       string  `json:"model,omitempty"`
	PromptSHA   string  `json:"prompt_sha,omitempty"`
	ToolsSHA    string  `json:"tools_sha,omitempty"`
}

type PolicyInput struct {
	Name              string   `json:"name"`
	Description       string   `json:"description"`
	AllowedOperations []string `json:"allowed_operations"`
	AllowedResources  []string `json:"allowed_resources"`
	DenyOperations    []string `json:"deny_operations"`
	MaxRate           int      `json:"max_rate"`
}

// NodeInput.Token: nil keeps the stored token, "" clears it.
type NodeInput struct {
	Name       string  `json:"name"`
	URL        string  `json:"url"`
	Deployment string  `json:"deployment"`
	Token      *string `json:"token"`
}

func (p Project) input() ProjectInput { return ProjectInput{p.Name, p.Description} }

func (a Agent) input() AgentInput {
	return AgentInput{
		a.ProjectID, a.Name, a.AgentID, a.Task, a.Framework, a.Enforcement,
		a.Deployment, a.NodeID, a.PolicyID, a.Model, a.PromptSHA, a.ToolsSHA,
	}
}

func (p Policy) input() PolicyInput {
	return PolicyInput{p.Name, p.Description, p.AllowedOperations, p.AllowedResources, p.DenyOperations, p.MaxRate}
}

func (n Node) input() NodeInput { return NodeInput{Name: n.Name, URL: n.URL, Deployment: n.Deployment} }

// -------------------------------------------------------------- validation

const (
	maxName        = 80
	maxDescription = 500
	maxTask        = 500
	maxListEntries = 100
	maxListEntry   = 200
	maxToken       = 512
)

var agentIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// fieldErrors collects one message per invalid field.
type fieldErrors map[string]string

func (f fieldErrors) add(field, msg string) {
	if _, dup := f[field]; !dup {
		f[field] = msg
	}
}

func (f fieldErrors) name(v string) {
	switch {
	case v == "":
		f.add("name", "is required")
	case utf8.RuneCountInString(v) > maxName:
		f.add("name", "must be at most 80 characters")
	case strings.ContainsAny(v, "\r\n"):
		f.add("name", "must be a single line")
	}
}

func (f fieldErrors) text(field, v string, limit int) {
	if utf8.RuneCountInString(v) > limit {
		f.add(field, "is too long")
	}
}

// noDollar rejects "$" in anything written to a gateway policy file: the
// gateway expands ${VAR} over the whole file and has no escape for a literal
// "$", so the value would silently change on load.
func (f fieldErrors) noDollar(field, v string) {
	if strings.Contains(v, "$") {
		f.add(field, `must not contain "$" (the gateway expands ${VAR} in its policy file)`)
	}
}

func (in *ProjectInput) normalize() fieldErrors {
	in.Name, in.Description = strings.TrimSpace(in.Name), strings.TrimSpace(in.Description)
	f := fieldErrors{}
	f.name(in.Name)
	f.text("description", in.Description, maxDescription)
	return f
}

// cleanList trims entries and drops blanks and repeats, keeping order.
func cleanList(in []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, v := range in {
		if v = strings.TrimSpace(v); v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func (f fieldErrors) list(field string, v []string) {
	if len(v) > maxListEntries {
		f.add(field, "has too many entries")
	}
	for _, e := range v {
		if utf8.RuneCountInString(e) > maxListEntry {
			f.add(field, "has an entry that is too long")
		}
		if strings.ContainsAny(e, "\r\n") {
			f.add(field, "entries must be single lines")
		}
		f.noDollar(field, e)
	}
}

func (in *PolicyInput) normalize() fieldErrors {
	in.Name, in.Description = strings.TrimSpace(in.Name), strings.TrimSpace(in.Description)
	in.AllowedOperations = cleanList(in.AllowedOperations)
	in.AllowedResources = cleanList(in.AllowedResources)
	in.DenyOperations = cleanList(in.DenyOperations)
	f := fieldErrors{}
	f.name(in.Name)
	f.text("description", in.Description, maxDescription)
	f.list("allowed_operations", in.AllowedOperations)
	f.list("allowed_resources", in.AllowedResources)
	f.list("deny_operations", in.DenyOperations)
	if in.MaxRate < 0 {
		f.add("max_rate", "must be 0 (no limit) or more")
	}
	return f
}

// normalizeURL accepts an http(s) base URL and returns it without a trailing
// slash, so endpoint paths can be appended.
func normalizeURL(raw string) (string, string) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	switch {
	case raw == "":
		return "", "is required"
	case err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https"):
		return "", "must be an http:// or https:// URL"
	case u.User != nil || u.RawQuery != "" || u.Fragment != "":
		return "", "must not carry credentials, a query or a fragment"
	}
	u.Path = strings.TrimRight(u.Path, "/")
	return u.String(), ""
}

func (in *NodeInput) normalize(reg *Registry) fieldErrors {
	in.Name, in.Deployment = strings.TrimSpace(in.Name), strings.TrimSpace(in.Deployment)
	f := fieldErrors{}
	f.name(in.Name)
	if u, msg := normalizeURL(in.URL); msg != "" {
		f.add("url", msg)
	} else {
		in.URL = u
	}
	if msg := reg.usable(KindDeployment, in.Deployment); msg != "" {
		f.add("deployment", msg)
	}
	if in.Token != nil && len(*in.Token) > maxToken {
		f.add("token", "is too long")
	}
	return f
}

// blankToNil treats "" as "not set", which is what a form sends for an
// empty select.
func blankToNil(p *string) *string {
	if p == nil || strings.TrimSpace(*p) == "" {
		return nil
	}
	v := strings.TrimSpace(*p)
	return &v
}

// normalize checks everything that needs no stored data. Whether the
// project, node and policy exist is checked by the caller.
func (in *AgentInput) normalize(reg *Registry) fieldErrors {
	in.Name, in.AgentID, in.Task = strings.TrimSpace(in.Name), strings.TrimSpace(in.AgentID), strings.TrimSpace(in.Task)
	in.Model, in.PromptSHA, in.ToolsSHA = strings.TrimSpace(in.Model), strings.TrimSpace(in.PromptSHA), strings.TrimSpace(in.ToolsSHA)
	in.Deployment, in.NodeID, in.PolicyID = blankToNil(in.Deployment), blankToNil(in.NodeID), blankToNil(in.PolicyID)
	f := fieldErrors{}
	f.name(in.Name)
	f.text("model", in.Model, 120)
	f.text("prompt_sha", in.PromptSHA, 128)
	f.text("tools_sha", in.ToolsSHA, 128)
	f.noDollar("model", in.Model)
	f.noDollar("prompt_sha", in.PromptSHA)
	f.noDollar("tools_sha", in.ToolsSHA)
	switch {
	case in.AgentID == "":
		f.add("agent_id", "is required")
	case !agentIDPattern.MatchString(in.AgentID):
		f.add("agent_id", "must be 1 to 63 lowercase letters, digits, hyphens or underscores, starting with a letter or digit")
	}
	f.text("task", in.Task, maxTask)
	if strings.ContainsAny(in.Task, "\r\n") {
		f.add("task", "must be a single line")
	}
	f.noDollar("task", in.Task)

	if msg := reg.usable(KindFramework, in.Framework); msg != "" {
		f.add("framework", msg)
	}
	if msg := reg.usable(KindEnforcement, in.Enforcement); msg != "" {
		f.add("enforcement", msg)
		return f
	}
	if fw := reg.get(KindFramework, in.Framework); fw != nil && fw.Status == StatusAvailable &&
		!contains(fw.Requires[KindEnforcement], in.Enforcement) {
		works := make([]string, len(fw.Requires[KindEnforcement]))
		for i, id := range fw.Requires[KindEnforcement] {
			works[i] = reg.name(KindEnforcement, id)
		}
		f.add("enforcement", fw.Name+" works only with: "+strings.Join(works, ", "))
	}
	if reg.get(KindEnforcement, in.Enforcement).Capabilities.NeedsNode {
		if in.Deployment == nil {
			f.add("deployment", "is required: this enforcement engine runs on a node")
		} else if msg := reg.usable(KindDeployment, *in.Deployment); msg != "" {
			f.add("deployment", msg)
		}
	} else {
		if in.Deployment != nil {
			f.add("deployment", "must be empty: this enforcement engine runs inside the agent's process")
		}
		if in.NodeID != nil {
			f.add("node_id", "must be empty: this enforcement engine runs inside the agent's process")
		}
	}
	return f
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
