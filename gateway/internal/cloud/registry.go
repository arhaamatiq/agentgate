package cloud

// The integration registry is the catalog of options an agent is assembled
// from. It is a flat list with a kind on every entry, so a new kind of
// option (a memory provider, a model, a tool source) is a new kind and new
// entries, not a new structure. Compatibility between entries is data
// (Requires), checked the same way for every kind.
//
// An entry is "available" only if this repository implements it; the catalog
// is code, not user data, so that claim is reviewed with the code it names.

const (
	KindFramework   = "framework"
	KindEnforcement = "enforcement"
	KindDeployment  = "deployment"

	StatusAvailable = "available"
	StatusPlanned   = "planned"
)

type Kind struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

type Capabilities struct {
	// NeedsNode: decisions are made on a gateway node, not in the agent's process.
	NeedsNode bool `json:"needs_node"`
	// LiveActivity: decisions can be streamed to the Activity view.
	LiveActivity bool `json:"live_activity"`
}

type Integration struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Vendor  string `json:"vendor,omitempty"`
	Summary string `json:"summary"`
	Status  string `json:"status"`
	// Requires lists, per kind, the entries this one works with.
	Requires     map[string][]string `json:"requires,omitempty"`
	Capabilities *Capabilities       `json:"capabilities,omitempty"`
	DocsURL      string              `json:"docs_url,omitempty"`
}

type Registry struct {
	Kinds        []Kind        `json:"kinds"`
	Integrations []Integration `json:"integrations"`
}

const (
	FrameworkAgentFramework = "microsoft-agent-framework"
	FrameworkOpenAI         = "openai-sdk"
	FrameworkLangChain      = "langchain"
	FrameworkMCP            = "mcp"

	EnforcementGateway = "go-gateway"
	EnforcementSDK     = "python-sdk"

	DeploymentAzure      = "azure"
	DeploymentLocal      = "local"
	DeploymentSelfHosted = "self-hosted"
)

const repoURL = "https://github.com/arhaamatiq/agentgate"

func docs(path string) string { return repoURL + "/blob/main/" + path }

// DefaultRegistry is what this repository implements today.
func DefaultRegistry() *Registry {
	gatewayOnly := map[string][]string{KindEnforcement: {EnforcementGateway}}
	either := map[string][]string{KindEnforcement: {EnforcementSDK, EnforcementGateway}}
	return &Registry{
		Kinds: []Kind{
			{KindFramework, "Framework", "How the agent is built, and where AgentGate hooks into its tool calls."},
			{KindEnforcement, "Enforcement engine", "What decides each tool call."},
			{KindDeployment, "Deployment target", "Where the gateway node runs."},
		},
		Integrations: []Integration{
			{ID: FrameworkAgentFramework, Kind: KindFramework, Name: "Microsoft Agent Framework", Vendor: "Microsoft",
				Summary:  "Agent Framework middleware that sends every tool call to the gateway before it runs, through the Agent Control Specification's pre_tool_call point.",
				Status:   StatusAvailable,
				Requires: gatewayOnly, DocsURL: docs("integrations/acs/README.md")},
			{ID: FrameworkOpenAI, Kind: KindFramework, Name: "OpenAI SDK", Vendor: "OpenAI",
				Summary:  "Patches the OpenAI Python SDK so tool calls in chat completion responses are checked before the agent acts on them.",
				Status:   StatusAvailable,
				Requires: either, DocsURL: docs("README.md#get-started")},
			{ID: FrameworkLangChain, Kind: KindFramework, Name: "LangChain", Vendor: "LangChain",
				Summary:  "Patches LangChain's BaseTool so every tool run is checked first.",
				Status:   StatusAvailable,
				Requires: either, DocsURL: docs("README.md#get-started")},
			{ID: FrameworkMCP, Kind: KindFramework, Name: "MCP", Vendor: "Model Context Protocol",
				Summary:  "Any MCP client, in any language. The gateway proxies the agent's MCP server and decides each tools/call before forwarding it.",
				Status:   StatusAvailable,
				Requires: gatewayOnly, DocsURL: docs("docs/gateway.md")},

			{ID: EnforcementGateway, Kind: KindEnforcement, Name: "Go Gateway",
				Summary:      "A central gateway decides for many agents: one policy file, one LLM judge, shared session history, an audit log, and a live decision feed.",
				Status:       StatusAvailable,
				Capabilities: &Capabilities{NeedsNode: true, LiveActivity: true}, DocsURL: docs("docs/gateway.md")},
			{ID: EnforcementSDK, Kind: KindEnforcement, Name: "Python SDK",
				Summary:      "The rule engine runs inside the agent's own process. No infrastructure, and no live activity here: decisions stay in that process.",
				Status:       StatusAvailable,
				Capabilities: &Capabilities{}, DocsURL: docs("README.md#get-started")},

			{ID: DeploymentAzure, Kind: KindDeployment, Name: "Microsoft Azure", Vendor: "Microsoft",
				Summary: "Gateway and judge on Azure Container Apps, from the reference deployment in this repository.",
				Status:  StatusAvailable, DocsURL: docs("deploy/azure/README.md")},
			{ID: DeploymentLocal, Kind: KindDeployment, Name: "Local machine",
				Summary: "The gateway binary or the Docker Compose stack on your own machine.",
				Status:  StatusAvailable, DocsURL: docs("docs/gateway.md")},
			{ID: DeploymentSelfHosted, Kind: KindDeployment, Name: "Self-hosted server",
				Summary: "Docker Compose or the Kubernetes manifests on a server you run.",
				Status:  StatusAvailable, DocsURL: docs("docs/gateway.md")},
			{ID: "aws", Kind: KindDeployment, Name: "AWS", Vendor: "Amazon",
				Summary: "No reference deployment yet.", Status: StatusPlanned},
			{ID: "gcp", Kind: KindDeployment, Name: "Google Cloud", Vendor: "Google",
				Summary: "No reference deployment yet.", Status: StatusPlanned},
		},
	}
}

func (r *Registry) get(kind, id string) *Integration {
	for i := range r.Integrations {
		if r.Integrations[i].Kind == kind && r.Integrations[i].ID == id {
			return &r.Integrations[i]
		}
	}
	return nil
}

// usable reports why id cannot be chosen for kind, or "" if it can.
func (r *Registry) usable(kind, id string) string {
	switch in := r.get(kind, id); {
	case id == "":
		return "is required"
	case in == nil:
		return "is not a known " + kind
	case in.Status != StatusAvailable:
		return in.Name + " is planned, not available yet"
	}
	return ""
}

func (r *Registry) name(kind, id string) string {
	if in := r.get(kind, id); in != nil {
		return in.Name
	}
	return id
}
