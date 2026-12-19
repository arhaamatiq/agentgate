package cloud

// Generated configuration: what to install and write to connect an agent,
// and the gateway policy files for a policy or a node.
//
// Everything here names APIs that exist in this repository: the Python
// library's protect_all / scope / agent_context (agentgate/firewall.py,
// agentgate/context.py), the gateway's policy file format (deploy/policy.yaml,
// loaded by gateway.LoadConfig), its MCP proxy at /mcp/{agent}, and the
// agentgate-acs package in integrations/acs. A change to one of those APIs
// has to change the text here.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

type File struct {
	Path        string `json:"path"`
	Language    string `json:"language"`
	Description string `json:"description"`
	Content     string `json:"content"`
}

type Step struct {
	Title  string `json:"title"`
	Detail string `json:"detail"`
}

type Setup struct {
	Summary string `json:"summary"`
	Steps   []Step `json:"steps"`
	Files   []File `json:"files"`
}

// ------------------------------------------------------------ policy files

type tenurePolicyBlock struct {
	VersionKey        string            `yaml:"version_key,omitempty"`
	AuditRate         float64           `yaml:"audit_rate,omitempty"`
	RiskHoldThreshold float64           `yaml:"risk_hold_threshold,omitempty"`
	ToolCategories    map[string]string `yaml:"tool_categories,omitempty"`
	Autonomous        []string          `yaml:"autonomous,flow,omitempty"`
	Supervised        []string          `yaml:"supervised,flow,omitempty"`
	Frozen            []string          `yaml:"frozen,flow,omitempty"`
}

// scopeEntry is one agent's entry in a gateway policy file (rules.Scope).
// Lists are written in flow style, as in deploy/policy.yaml.
type scopeEntry struct {
	Task              string             `yaml:"task,omitempty"`
	AllowedOperations []string           `yaml:"allowed_operations,flow"`
	AllowedResources  []string           `yaml:"allowed_resources,flow"`
	DenyOperations    []string           `yaml:"deny_operations,flow,omitempty"`
	MaxRate           int                `yaml:"max_rate,omitempty"`
	Tenure            *tenurePolicyBlock `yaml:"tenure,omitempty"`
}

func entry(task string, p Policy) scopeEntry {
	return scopeEntry{Task: task, AllowedOperations: list(p.AllowedOperations), AllowedResources: list(p.AllowedResources), DenyOperations: p.DenyOperations, MaxRate: p.MaxRate}
}

// envRef is a ${VAR} reference: the gateway replaces it from its own
// environment when it loads the file.
func envRef(name string) string { return "${" + name + "}" }

type mcpBlock struct {
	Upstreams map[string]string `yaml:"upstreams"`
}

var mcpUpstream = &mcpBlock{map[string]string{"default": envRef("AGENTGATE_MCP_UPSTREAM")}}

type feedBlock struct {
	Enabled bool   `yaml:"enabled"`
	Token   string `yaml:"token"`
}

// policyDoc is the part of a gateway config this service generates. The
// gateway fills everything else from its defaults and AGENTGATE_* variables.
type policyDoc struct {
	Feed   *feedBlock            `yaml:"feed,omitempty"`
	MCP    *mcpBlock             `yaml:"mcp,omitempty"`
	Agents map[string]scopeEntry `yaml:"agents"`
}

// render writes doc under a comment header. Values go through the YAML
// encoder, so a name or resource with YAML syntax in it cannot break the file.
func render(header []string, doc policyDoc) string {
	var b bytes.Buffer
	for _, line := range header {
		b.WriteString(strings.TrimRight("# "+line, " ") + "\n")
	}
	b.WriteString("\n")
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	_ = enc.Encode(doc) // cannot fail: the document is strings, ints and bools
	_ = enc.Close()
	return b.String()
}

// policyFile is a policy on its own, for pasting into a gateway policy file.
func policyFile(p Policy) File {
	return File{
		Path: "policy.yaml", Language: "yaml",
		Description: fmt.Sprintf("Policy %q as an entry in a gateway policy file.", p.Name),
		Content: render([]string{
			fmt.Sprintf("Policy %q as an entry in an AgentGate gateway policy file.", p.Name),
			"Replace <agent-id> with the agent's ID, and add a task line describing its job.",
		}, policyDoc{Agents: map[string]scopeEntry{"<agent-id>": entry("", p)}}),
	}
}

// nodePolicyFile is the complete policy file for one node: every agent
// assigned to it that has a policy. An agent without a policy is left out
// on purpose, because the gateway blocks agents its file does not list, and
// an entry with an empty scope would allow more than nothing.
func nodePolicyFile(n Node, agents []Agent, policies []Policy) File {
	return nodePolicyFileWithTenure(n, agents, policies, nil)
}

func nodePolicyFileWithTenure(n Node, agents []Agent, policies []Policy, tenureByAgent map[string]*tenurePolicyBlock) File {
	byID := map[string]Policy{}
	for _, p := range policies {
		byID[p.ID] = p
	}
	doc := policyDoc{
		Feed:   &feedBlock{Enabled: true, Token: envRef("AGENTGATE_FEED_TOKEN")},
		MCP:    mcpUpstream,
		Agents: map[string]scopeEntry{},
	}
	var missing []string
	for _, a := range agents {
		switch {
		case !eq(a.NodeID, n.ID):
		case a.PolicyID == nil:
			missing = append(missing, a.AgentID)
		default:
			e := entry(a.Task, byID[*a.PolicyID])
			if tenureByAgent != nil {
				e.Tenure = tenureByAgent[a.ID]
			}
			doc.Agents[a.AgentID] = e
		}
	}
	header := []string{
		fmt.Sprintf("AgentGate gateway policy for node %q.", n.Name),
		"Generated by AgentGate Cloud from the agents assigned to this node.",
		"",
		"    agentgate-gateway serve --config policy.yaml",
		"",
		"${VAR} is replaced from the gateway's environment when the file is loaded:",
		"  AGENTGATE_FEED_TOKEN    bearer token for the decision feed (empty: no token needed)",
		"  AGENTGATE_MCP_UPSTREAM  the MCP server this gateway fronts, for agents that connect over MCP",
	}
	if len(missing) > 0 {
		header = append(header, "",
			"Not listed, because no policy is assigned. The gateway blocks every call from them:",
			"  "+strings.Join(missing, ", "))
	}
	return File{
		Path: "policy.yaml", Language: "yaml",
		Description: fmt.Sprintf("Gateway policy file for node %q: %d of its %d agents.",
			n.Name, len(doc.Agents), len(doc.Agents)+len(missing)),
		Content: render(header, doc),
	}
}

// ------------------------------------------------------------ agent setup

// str renders s as a quoted string literal that is valid in both Python and
// JSON.
func str(s string) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return strings.TrimSuffix(b.String(), "\n")
}

func pyList(v []string) string {
	q := make([]string, len(v))
	for i, s := range v {
		q[i] = str(s)
	}
	return "[" + strings.Join(q, ", ") + "]"
}

const sourceInstall = "git+" + repoURL

// buildSetup describes how to connect an agent with the chosen framework,
// enforcement engine and deployment target. in must already be valid.
func (s *Server) buildSetup(in AgentInput, node *Node, policy *Policy) Setup {
	names := []string{s.registry.name(KindFramework, in.Framework), s.registry.name(KindEnforcement, in.Enforcement)}
	if in.Deployment != nil {
		names = append(names, s.registry.name(KindDeployment, *in.Deployment))
	}
	out := Setup{Summary: strings.Join(names, " · "), Steps: []Step{}, Files: []File{}}
	step := func(title, detail string) { out.Steps = append(out.Steps, Step{title, detail}) }
	file := func(path, language, description, content string) {
		out.Files = append(out.Files, File{path, language, description, content})
	}

	if in.Enforcement == EnforcementSDK {
		sdkSetup(in, policy, step, file)
		return out
	}

	// Enforced by a gateway node: the node, then the agent's policy on it,
	// then the framework's hook pointing at it.
	url := "https://<your-gateway-host>"
	switch {
	case node != nil:
		url = node.URL
		step("Gateway node", fmt.Sprintf("This agent is assigned to node %q at %s.", node.Name, node.URL))
	case *in.Deployment == DeploymentLocal:
		url = "http://localhost:8080"
		step("Run a gateway node", "From a clone of the repository, start the stack with `docker compose up -d --build`, "+
			"or run the gateway binary: `agentgate-gateway serve --config policy.yaml`. "+
			"Set AGENTGATE_DECISION_FEED=true so its decisions appear in Activity, then register it under Nodes.")
	case *in.Deployment == DeploymentAzure:
		step("Run a gateway node", "Deploy the gateway and judge to Azure Container Apps with the reference deployment "+
			"in deploy/azure, then register the gateway's URL under Nodes.")
	default:
		step("Run a gateway node", "Run the Docker Compose stack, or apply the Kubernetes manifests in deploy/k8s, "+
			"on your server. Set AGENTGATE_DECISION_FEED=true so its decisions appear in Activity, "+
			"then register the gateway's URL under Nodes.")
	}

	if policy == nil {
		step("Assign a policy", fmt.Sprintf("No policy is assigned yet, so there is no policy file entry to give the "+
			"gateway. A gateway with a policy file blocks every call from an agent the file does not list (%q here).", in.AgentID))
	} else {
		doc := policyDoc{Agents: map[string]scopeEntry{in.AgentID: entry(in.Task, *policy)}}
		header := []string{fmt.Sprintf("Entry for agent %q, from policy %q.", in.AgentID, policy.Name),
			"Add it to the gateway's policy file and restart the gateway."}
		if in.Framework == FrameworkMCP {
			doc.MCP = mcpUpstream
			header = append(header, "AGENTGATE_MCP_UPSTREAM is the MCP server the gateway fronts for this agent.")
		}
		file("policy.yaml", "yaml", "This agent's entry in the gateway's policy file.", render(header, doc))
		detail := "Add the entry in policy.yaml to the gateway's policy file and restart the gateway. " +
			"A gateway with a policy file blocks every call from an agent the file does not list."
		if node != nil {
			detail += fmt.Sprintf(" The complete file for node %q, with all of its agents, is on the node's page.", node.Name)
		}
		step("Give the gateway this agent's policy", detail)
	}

	switch in.Framework {
	case FrameworkAgentFramework:
		file("requirements.txt", "text", "The AgentGate integration for Microsoft Agent Framework, installed from this repository.",
			"agentgate-acs[agent-framework] @ "+sourceInstall+"#subdirectory=integrations/acs\n")
		file("agent.py", "python", "Add the AgentGate middleware to the agent.", fmt.Sprintf(`from agent_framework import Agent
from agentgate_acs import agentgate_middleware

agent = Agent(
    client=client,  # your chat client
    name=%[1]s,
    tools=[...],  # your tools
    # Keep it first: middleware listed before it runs outside AgentGate's checks.
    middleware=[agentgate_middleware(gateway_url=%[2]s, agent_id=%[1]s)],
)
`, str(in.AgentID), str(url)))
		step("Add the middleware", "Install requirements.txt and pass agentgate_middleware to the Agent, as in agent.py. "+
			"It binds the Agent Control Specification's pre_tool_call point to the gateway: every tool call is "+
			"decided before it runs, a blocked call reaches the model as a tool error, and if the gateway cannot "+
			"be reached the call is blocked.")

	case FrameworkOpenAI, FrameworkLangChain:
		extras, patched := "gateway", "the OpenAI SDK"
		if in.Framework == FrameworkLangChain {
			extras, patched = "gateway,langchain", "LangChain's BaseTool"
		}
		file("requirements.txt", "text", "The AgentGate Python library with its gateway client, installed from this repository.",
			"# protect_all(gateway_url=...) needs the install from source until the next PyPI release.\n"+
				"agentgate-py["+extras+"] @ "+sourceInstall+"\n")
		file("agent.py", "python", "Send every tool call to the gateway.", fmt.Sprintf(`import agentgate

# Patches %[4]s. Every check goes to the gateway; if it cannot be
# reached, the call is blocked.
agentgate.protect_all(gateway_url=%[1]s)

with agentgate.agent_context(agent_id=%[2]s, task_description=%[3]s):
    run_agent()  # your agent; a blocked tool call raises agentgate.FirewallBlockedError
`, str(url), str(in.AgentID), str(in.Task), patched))
		step("Point the library at the gateway", "Install requirements.txt and call agentgate.protect_all(gateway_url=...) "+
			"once at startup, then run the agent inside agentgate.agent_context so the gateway knows which agent is calling, "+
			"as in agent.py.")

	case FrameworkMCP:
		b, _ := json.MarshalIndent(map[string]any{"mcpServers": map[string]any{
			in.AgentID: map[string]string{"type": "http", "url": url + "/mcp/" + in.AgentID},
		}}, "", "  ")
		file("mcp.json", "json", "MCP client configuration: the gateway's Streamable HTTP endpoint for this agent. "+
			"Key names differ between MCP clients; the URL is what matters.", string(b)+"\n")
		step("Set the gateway's upstream", "Set AGENTGATE_MCP_UPSTREAM on the gateway to the URL of the MCP server it "+
			"should front. The agent reaches that server only through the gateway.")
		step("Point the MCP client at the gateway", fmt.Sprintf("Use %s/mcp/%s as the server URL, as in mcp.json. "+
			"The gateway decides each tools/call before forwarding it; a blocked call comes back as a tool error that says why.",
			url, in.AgentID))
	}
	return out
}

// sdkSetup is the in-process path: the rule engine runs inside the agent.
func sdkSetup(in AgentInput, policy *Policy, step func(string, string), file func(string, string, string, string)) {
	pkg := "agentgate-py"
	if in.Framework == FrameworkLangChain {
		pkg = "agentgate-py[langchain]"
	}
	file("requirements.txt", "text", "The AgentGate Python library.", pkg+"\n")

	args := []string{"task=" + str(in.Task)}
	if policy != nil {
		args = append(args, "allowed_operations="+pyList(policy.AllowedOperations),
			"allowed_resources="+pyList(policy.AllowedResources))
		if len(policy.DenyOperations) > 0 {
			args = append(args, "deny_operations="+pyList(policy.DenyOperations))
		}
		if policy.MaxRate > 0 {
			args = append(args, fmt.Sprintf("max_rate=%d", policy.MaxRate))
		}
	}
	args = append(args, "agent_id="+str(in.AgentID))
	file("agent.py", "python", "Patch the framework and run the agent inside a scope.", fmt.Sprintf(`import agentgate

agentgate.protect_all()  # patches the OpenAI SDK and LangChain if installed

with agentgate.scope(
    %s,
):
    run_agent()  # your agent; a blocked tool call raises agentgate.FirewallBlockedError
`, strings.Join(args, ",\n    ")))

	step("Install the library", "Install requirements.txt. Calls the rules cannot settle go to an LLM judge, which "+
		"needs OPENAI_API_KEY (or AGENTGATE_JUDGE_API_KEY); without a judge those calls are blocked.")
	if policy == nil {
		step("Assign a policy", "No policy is assigned yet, so the scope in agent.py carries only the task and the "+
			"agent's ID, with no allowed operations or resources. Assign a policy to generate them.")
	}
	step("Run the agent inside a scope", "Call agentgate.protect_all() once at startup and wrap the agent run in "+
		"agentgate.scope, as in agent.py.")
	step("Know what you will not see here", "The engine runs inside the agent's process, so its decisions are logged "+
		"there and do not appear in Activity. Use the Go Gateway to see them live.")
}
