import { Link } from "react-router-dom";
import { api } from "../api/client";
import { useApp } from "../app/AppContext";
import { AgentsIcon, PlusIcon } from "../components/icons";
import { Avatar, EmptyState, ErrorNotice, Loading, NodeStatusBadge, Page, TableScroll, Tag } from "../components/ui";
import { useQuery } from "../hooks/useQuery";
import { plural } from "../lib/format";
import { integrationName } from "../lib/registry";

export function AgentsPage() {
  const { canEdit, registry } = useApp();
  const agents = useQuery("agents", (s) => api.agents(undefined, s));
  const projects = useQuery("projects", (s) => api.projects(s));
  const nodes = useQuery("nodes", (s) => api.nodes(s));
  const policies = useQuery("policies", (s) => api.policies(s));

  const projectName = (id: string) => (projects.data ?? []).find((p) => p.id === id)?.name ?? "—";
  const nodeOf = (id: string | null) => (id ? (nodes.data ?? []).find((n) => n.id === id) : undefined);
  const policyName = (id: string | null) => (id ? (policies.data ?? []).find((p) => p.id === id)?.name ?? "—" : "—");

  return (
    <Page
      title="Agents"
      description="Each agent is a persistent identity: the name it presents to a gateway, how it is enforced, and the policy it runs under."
      actions={
        canEdit ? (
          <Link className="btn btn-primary" to="/agents/new">
            <PlusIcon /> Connect agent
          </Link>
        ) : undefined
      }
      meta={agents.data && agents.data.length > 0 ? <span className="count-line">{plural(agents.data.length, "agent")}</span> : undefined}
    >
      <ErrorNotice error={agents.error} onRetry={agents.reload} />
      {!agents.data ? (
        agents.loading && <Loading label="Loading agents" />
      ) : agents.data.length === 0 ? (
        <EmptyState
          title="No agents connected"
          icon={<AgentsIcon />}
          action={
            canEdit ? (
              <Link className="btn btn-primary" to="/agents/new">
                Connect agent
              </Link>
            ) : undefined
          }
        >
          Connect an agent to choose its framework, how its tool calls are enforced, and where that runs.
        </EmptyState>
      ) : (
        <TableScroll label="Agents">
          <table className="table">
            <caption className="sr-only">Agents in this workspace</caption>
            <thead>
              <tr>
                <th scope="col">Name</th>
                <th scope="col">Project</th>
                <th scope="col">Framework</th>
                <th scope="col">Enforcement</th>
                <th scope="col">Node</th>
                <th scope="col">Policy</th>
              </tr>
            </thead>
            <tbody>
              {agents.data.map((a) => {
                const node = nodeOf(a.node_id);
                return (
                  <tr key={a.id}>
                    <th scope="row" className="cell-main">
                      <span className="name-cell">
                        <Avatar name={a.name} id={a.agent_id} />
                        <span>
                          <Link to={`/agents/${a.id}`}>{a.name}</Link>
                          <span className="cell-sub mono">{a.agent_id}</span>
                        </span>
                      </span>
                    </th>
                    <td>
                      <Link to={`/projects/${a.project_id}`}>{projectName(a.project_id)}</Link>
                    </td>
                    <td>
                      <Tag tone="violet">{integrationName(registry, a.framework)}</Tag>
                    </td>
                    <td>
                      <Tag tone={a.enforcement === "go-gateway" ? "blue" : "teal"}>{integrationName(registry, a.enforcement)}</Tag>
                    </td>
                    <td>
                      {node ? (
                        <span className="badge-row">
                          <span className="nowrap">{node.name}</span>
                          <NodeStatusBadge status={node.status} />
                        </span>
                      ) : (
                        <span className="muted">—</span>
                      )}
                    </td>
                    <td>
                      {a.policy_id ? <Link to={`/policies/${a.policy_id}`}>{policyName(a.policy_id)}</Link> : <span className="muted">None</span>}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </TableScroll>
      )}
    </Page>
  );
}
