import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api } from "../api/client";
import type { Decision } from "../api/types";
import { useApp } from "../app/AppContext";
import { DecisionDetail, DecisionTable } from "../components/decisions";
import { ActivityIcon, ArrowRightIcon, EditIcon, RefreshIcon, TrashIcon } from "../components/icons";
import {
  Avatar,
  DefinitionList,
  EmptyState,
  ErrorNotice,
  FileTabs,
  FormDialog,
  Loading,
  NodeStatusBadge,
  Page,
  Section,
  SetupSteps,
  Tag,
} from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useQuery } from "../hooks/useQuery";
import { findIntegration, integrationName } from "../lib/registry";

const RECENT = 20;

export function AgentDetailPage() {
  const { id = "" } = useParams();
  const { canEdit, registry, announce } = useApp();
  const navigate = useNavigate();
  const agent = useQuery(`agent:${id}`, (s) => api.agent(id, s));
  const setup = useQuery(`agent-setup:${id}`, (s) => api.agentSetup(id, s));
  const projects = useQuery("projects", (s) => api.projects(s));
  const nodes = useQuery("nodes", (s) => api.nodes(s));
  const policies = useQuery("policies", (s) => api.policies(s));
  const gatewayId = agent.data?.agent_id;
  const recent = useQuery(`agent-activity:${gatewayId ?? ""}`, (s) =>
    gatewayId ? api.activity({ agent: gatewayId, limit: RECENT }, s) : Promise.resolve({ decisions: [], sources: [] }),
  );
  const [open, setOpen] = useState<Decision | null>(null);
  const [deleting, setDeleting] = useState(false);
  const remove = useAction(async () => {
    await api.deleteAgent(id);
    announce(`Agent ${agent.data?.name ?? ""} deleted.`, { toast: true });
    navigate("/agents");
  });

  if (!agent.data) {
    return (
      <Page title="Agent" crumbs={[{ to: "/agents", label: "Agents" }]}>
        <ErrorNotice error={agent.error} onRetry={agent.reload} />
        {agent.loading && <Loading label="Loading agent" />}
      </Page>
    );
  }
  const a = agent.data;
  const project = (projects.data ?? []).find((p) => p.id === a.project_id);
  const node = a.node_id ? (nodes.data ?? []).find((n) => n.id === a.node_id) : undefined;
  const policy = a.policy_id ? (policies.data ?? []).find((p) => p.id === a.policy_id) : undefined;
  const enforcement = findIntegration(registry, a.enforcement);
  const live = enforcement?.capabilities?.live_activity === true;
  const decisions = recent.data?.decisions ?? [];

  return (
    <Page
      title={a.name}
      description={a.task || undefined}
      crumbs={[{ to: "/agents", label: "Agents" }]}
      lead={<Avatar name={a.name} id={a.agent_id} />}
      meta={
        <>
          <Tag mono tone="neutral">
            {a.agent_id}
          </Tag>
          <Tag tone="violet">{integrationName(registry, a.framework)}</Tag>
          <Tag tone={a.enforcement === "go-gateway" ? "blue" : "teal"}>{integrationName(registry, a.enforcement)}</Tag>
        </>
      }
      actions={
        canEdit ? (
          <>
            <Link className="btn" to={`/agents/${a.id}/edit`}>
              <EditIcon /> Edit
            </Link>
            <button
              type="button"
              className="btn btn-danger-quiet"
              onClick={() => {
                remove.reset();
                setDeleting(true);
              }}
            >
              <TrashIcon /> Delete
            </button>
          </>
        ) : undefined
      }
    >
      <div className="layout-aside">
        <Section title="Setup" description={setup.data?.summary}>
          <ErrorNotice error={setup.error} onRetry={setup.reload} />
          {setup.loading && !setup.data && <Loading label="Generating setup" />}
          {setup.data && (
            <>
              <SetupSteps steps={setup.data.steps} />
              <FileTabs label="Setup files" files={setup.data.files} canDownload />
            </>
          )}
        </Section>

        <Section title="Identity and configuration" panel flush>
          <DefinitionList
            items={[
              ["Agent ID", <span className="mono">{a.agent_id}</span>],
              ["Project", project ? <Link to={`/projects/${project.id}`}>{project.name}</Link> : "—"],
              ["Framework", integrationName(registry, a.framework)],
              ["Enforcement engine", integrationName(registry, a.enforcement)],
              ["Deployment target", a.deployment ? integrationName(registry, a.deployment) : "Not applicable"],
              [
                "Node",
                node ? (
                  <span className="badge-row">
                    <Link to="/nodes">{node.name}</Link> <NodeStatusBadge status={node.status} />
                  </span>
                ) : enforcement?.capabilities?.needs_node ? (
                  "None assigned yet"
                ) : (
                  "Not applicable"
                ),
              ],
              ["Policy", policy ? <Link to={`/policies/${policy.id}`}>{policy.name}</Link> : "None assigned"],
            ]}
          />
        </Section>
      </div>

      <Section
        title="Recent decisions"
        actions={
          <>
            <button type="button" className="btn btn-small" onClick={recent.reload}>
              <RefreshIcon /> Refresh
            </button>
            <Link to={`/activity?agent=${encodeURIComponent(a.agent_id)}`}>
              Open in Activity <ArrowRightIcon width={14} height={14} />
            </Link>
          </>
        }
      >
        <ErrorNotice error={recent.error} onRetry={recent.reload} />
        {recent.loading && !recent.data ? (
          <Loading label="Loading decisions" />
        ) : decisions.length === 0 ? (
          <EmptyState title="No decisions from this agent yet" icon={<ActivityIcon />}>
            {live
              ? "Decisions appear once the agent makes a tool call through a node whose decision feed is on."
              : `${enforcement?.name ?? "This enforcement engine"} decides inside the agent's process, so its decisions are logged there and not streamed here.`}
          </EmptyState>
        ) : (
          <DecisionTable
            decisions={decisions}
            caption={`The ${decisions.length} most recent decisions for ${a.agent_id}`}
            onOpen={setOpen}
          />
        )}
      </Section>

      <DecisionDetail decision={open} onClose={() => setOpen(null)} />
      <FormDialog
        open={deleting}
        title="Delete agent"
        submitLabel="Delete agent"
        danger
        pending={remove.pending}
        error={remove.error}
        onSubmit={() => void remove.run()}
        onClose={() => setDeleting(false)}
      >
        <p>
          Delete <strong>{a.name}</strong>? Its record here is removed; the gateway keeps enforcing whatever policy
          file it already has.
        </p>
      </FormDialog>
    </Page>
  );
}
