import { Link } from "react-router-dom";
import { api } from "../api/client";
import { useApp } from "../app/AppContext";
import { PlusIcon } from "../components/icons";
import { EmptyState, ErrorNotice, Loading, Page, TableScroll } from "../components/ui";
import { useQuery } from "../hooks/useQuery";
import { integrationName } from "../lib/registry";

export function AgentsPage() {
  const { canEdit, registry } = useApp();
  const agents = useQuery("agents", (s) => api.agents(undefined, s));
  const projects = useQuery("projects", (s) => api.projects(s));
  const nodes = useQuery("nodes", (s) => api.nodes(s));
  const policies = useQuery("policies", (s) => api.policies(s));

  const projectName = (id: string) => (projects.data ?? []).find((p) => p.id === id)?.name ?? "—";
  const nodeName = (id: string | null) => (id ? (nodes.data ?? []).find((n) => n.id === id)?.name ?? "—" : "—");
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
    >
      <ErrorNotice error={agents.error} onRetry={agents.reload} />
      {!agents.data ? (
        agents.loading && <Loading label="Loading agents" />
      ) : agents.data.length === 0 ? (
        <EmptyState
          title="No agents connected"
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
                <th scope="col">Agent ID</th>
                <th scope="col">Project</th>
                <th scope="col">Framework</th>
                <th scope="col">Enforcement</th>
                <th scope="col">Node</th>
                <th scope="col">Policy</th>
              </tr>
            </thead>
            <tbody>
              {agents.data.map((a) => (
                <tr key={a.id}>
                  <th scope="row">
                    <Link to={`/agents/${a.id}`}>{a.name}</Link>
                  </th>
                  <td className="mono">{a.agent_id}</td>
                  <td>
                    <Link to={`/projects/${a.project_id}`}>{projectName(a.project_id)}</Link>
                  </td>
                  <td>{integrationName(registry, a.framework)}</td>
                  <td>{integrationName(registry, a.enforcement)}</td>
                  <td>{nodeName(a.node_id)}</td>
                  <td>{a.policy_id ? <Link to={`/policies/${a.policy_id}`}>{policyName(a.policy_id)}</Link> : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableScroll>
      )}
    </Page>
  );
}
