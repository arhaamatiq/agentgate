import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import type { Decision } from "../api/types";
import { useApp } from "../app/AppContext";
import { DecisionDetail, DecisionTable } from "../components/decisions";
import { EmptyState, ErrorNotice, FeedBadge, Loading, NodeStatusBadge, Page, Section } from "../components/ui";
import { useQuery } from "../hooks/useQuery";
import { blockRate } from "../lib/activity";
import { formatPercent, plural } from "../lib/format";

const LATEST = 8;
const SAMPLE = 200;

export function OverviewPage() {
  const { meta, canEdit } = useApp();
  const projects = useQuery("projects", (s) => api.projects(s));
  const agents = useQuery("agents", (s) => api.agents(undefined, s));
  const policies = useQuery("policies", (s) => api.policies(s));
  const nodes = useQuery("nodes", (s) => api.nodes(s));
  const activity = useQuery("activity-overview", (s) => api.activity({ limit: SAMPLE }, s));
  const [open, setOpen] = useState<Decision | null>(null);

  const counts: { label: string; to: string; value: number | undefined }[] = [
    { label: "Projects", to: "/projects", value: projects.data?.length },
    { label: "Agents", to: "/agents", value: agents.data?.length },
    { label: "Policies", to: "/policies", value: policies.data?.length },
    { label: "Nodes", to: "/nodes", value: nodes.data?.length },
  ];
  const decisions = activity.data?.decisions ?? [];
  const rate = blockRate(decisions);
  const loadError = projects.error ?? agents.error ?? policies.error ?? nodes.error;

  return (
    <Page
      title="Overview"
      description={`What is connected in the ${meta.workspace.name} workspace and what its gateways decided most recently.`}
    >
      <ErrorNotice error={loadError} />

      <ul className="stat-grid" aria-label="Workspace totals">
        {counts.map((c) => (
          <li key={c.label}>
            <Link className="stat" to={c.to}>
              <span className="stat-value">{c.value ?? "–"}</span>
              <span className="stat-label">{c.label}</span>
            </Link>
          </li>
        ))}
      </ul>

      <Section title="Node health" actions={<Link to="/nodes">All nodes</Link>}>
        {nodes.loading && !nodes.data ? (
          <Loading label="Checking nodes" />
        ) : (nodes.data ?? []).length === 0 ? (
          <EmptyState
            title="No nodes yet"
            action={
              canEdit ? (
                <Link className="btn btn-primary" to="/nodes">
                  Register a node
                </Link>
              ) : undefined
            }
          >
            A node is an AgentGate gateway you run. Register one to see its health and its decisions here.
          </EmptyState>
        ) : (
          <ul className="node-list">
            {(nodes.data ?? []).map((n) => (
              <li key={n.id} className="node-row">
                <div>
                  <p className="node-name">{n.name}</p>
                  <p className="mono muted wrap-anywhere">{n.url}</p>
                </div>
                <div className="badge-row">
                  <NodeStatusBadge status={n.status} />
                  <FeedBadge feed={n.feed} />
                </div>
              </li>
            ))}
          </ul>
        )}
      </Section>

      <Section title="Latest decisions" actions={<Link to="/activity">Open live activity</Link>}>
        <ErrorNotice error={activity.error} onRetry={activity.reload} />
        {activity.loading && !activity.data ? (
          <Loading label="Loading decisions" />
        ) : decisions.length === 0 ? (
          <EmptyState title="No decisions yet">
            Decisions appear here once an agent makes a tool call through a node whose decision feed is on.
          </EmptyState>
        ) : (
          <>
            <p className="block-rate">
              <strong>{formatPercent(rate.rate)}</strong> blocked: {rate.blocked} of the latest{" "}
              {plural(rate.total, "decision")} loaded.
            </p>
            <DecisionTable
              decisions={decisions.slice(0, LATEST)}
              caption={`The ${Math.min(LATEST, decisions.length)} most recent decisions`}
              onOpen={setOpen}
            />
          </>
        )}
      </Section>

      <DecisionDetail decision={open} onClose={() => setOpen(null)} />
    </Page>
  );
}
