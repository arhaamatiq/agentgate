import { useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import type { Decision } from "../api/types";
import { useApp } from "../app/AppContext";
import { DecisionChart } from "../components/charts";
import { DecisionDetail, DecisionTable } from "../components/decisions";
import {
  ActivityIcon,
  AgentsIcon,
  ArrowRightIcon,
  BlockIcon,
  ChevronRightIcon,
  GaugeIcon,
  NodesIcon,
  PlusIcon,
  PoliciesIcon,
  ProjectsIcon,
  WarnIcon,
} from "../components/icons";
import {
  EmptyState,
  ErrorNotice,
  FeedBadge,
  Kpi,
  Loading,
  Meter,
  NodeStatusBadge,
  Page,
  Section,
} from "../components/ui";
import { useQuery } from "../hooks/useQuery";
import { blockRate } from "../lib/activity";
import { formatLatency, formatPercent, plural } from "../lib/format";
import { compact, summarize, type Tone } from "../lib/stats";

const LATEST = 8;
const SAMPLE = 200;

function latencyParts(us: number | null): [string, string] {
  if (us === null) return ["—", ""];
  const text = formatLatency(us);
  const i = text.lastIndexOf(" ");
  return i > 0 ? [text.slice(0, i), text.slice(i + 1)] : [text, ""];
}

export function OverviewPage() {
  const { meta, canEdit } = useApp();
  const projects = useQuery("projects", (s) => api.projects(s));
  const agents = useQuery("agents", (s) => api.agents(undefined, s));
  const policies = useQuery("policies", (s) => api.policies(s));
  const nodes = useQuery("nodes", (s) => api.nodes(s));
  const activity = useQuery("activity-overview", (s) => api.activity({ limit: SAMPLE }, s));
  const [open, setOpen] = useState<Decision | null>(null);

  const counts: { label: string; to: string; value: number | undefined; icon: ReactNode; tone: Tone }[] = [
    { label: "Projects", to: "/projects", value: projects.data?.length, icon: <ProjectsIcon />, tone: "violet" },
    { label: "Agents", to: "/agents", value: agents.data?.length, icon: <AgentsIcon />, tone: "blue" },
    { label: "Policies", to: "/policies", value: policies.data?.length, icon: <PoliciesIcon />, tone: "teal" },
    { label: "Nodes", to: "/nodes", value: nodes.data?.length, icon: <NodesIcon />, tone: "amber" },
  ];
  const decisions = activity.data?.decisions ?? [];
  const rate = blockRate(decisions);
  const s = summarize(decisions);
  const [p50, p50Unit] = latencyParts(s.p50);
  const loadError = projects.error ?? agents.error ?? policies.error ?? nodes.error;
  const online = (nodes.data ?? []).filter((n) => n.status === "online").length;
  const setup = [
    {
      to: "/nodes",
      label: "Register a gateway node",
      detail: "The gateway decides every tool call. This workspace reads its health and its decisions.",
      done: (nodes.data?.length ?? 0) > 0,
    },
    { to: "/policies", label: "Write a policy", detail: "Which operations, on which resources, how often.", done: (policies.data?.length ?? 0) > 0 },
    {
      to: "/agents/new",
      label: "Connect an agent",
      detail: "Pick its framework and engine, then copy the generated setup into the agent.",
      done: (agents.data?.length ?? 0) > 0,
    },
    { to: "/activity", label: "Watch decisions", detail: "Every allowed and blocked call, live, with the reasoning behind it.", done: decisions.length > 0 },
  ];

  return (
    <Page
      title="Overview"
      description={`What is connected in the ${meta.workspace.name} workspace and what its gateways decided most recently.`}
      actions={
        <>
          <Link className="btn" to="/activity">
            <ActivityIcon /> Live activity
          </Link>
          {canEdit && (
            <Link className="btn btn-primary" to="/agents/new">
              <PlusIcon /> Connect agent
            </Link>
          )}
        </>
      }
    >
      <ErrorNotice error={loadError} />

      <ul className="inventory" aria-label="Workspace totals">
        {counts.map((c) => (
          <li key={c.label}>
            <Link className="inventory-item" to={c.to}>
              <span className={`inventory-icon tone-${c.tone}`}>{c.icon}</span>
              <span className="inventory-text">
                <span className="inventory-label">{c.label}</span>
                <span className="inventory-value">{c.value ?? "–"}</span>
              </span>
              <ChevronRightIcon className="chevron" />
            </Link>
          </li>
        ))}
      </ul>

      <section className="section" aria-label={`The latest ${SAMPLE} decisions at a glance`}>
        <div className="kpis">
          <Kpi
            label="Decisions"
            icon={<ActivityIcon />}
            value={activity.data ? compact(s.total) : "–"}
            sub={`The latest ${SAMPLE} at most, across every node`}
          />
          <Kpi
            label="Block rate"
            icon={<BlockIcon />}
            value={formatPercent(rate.rate)}
            sub={`${plural(s.blocked, "call")} stopped before running`}
          >
            <Meter value={rate.rate} kind="block" />
          </Kpi>
          <Kpi
            label="Fail-closed"
            icon={<WarnIcon />}
            value={activity.data ? compact(s.failClosed) : "–"}
            sub="Blocked because a dependency gave no answer"
          />
          <Kpi
            label="Median latency"
            icon={<GaugeIcon />}
            value={p50}
            unit={p50Unit}
            sub={s.p99 === null ? "No decisions yet" : `p99 ${formatLatency(s.p99)}, measured at the gateway`}
          />
        </div>
      </section>

      <DecisionChart
        title="Decisions over time"
        decisions={decisions}
        subtitle={
          decisions.length > 0 ? (
            <>
              <strong>{formatPercent(rate.rate)}</strong> blocked: {rate.blocked} of the latest{" "}
              {plural(rate.total, "decision")} loaded.
            </>
          ) : (
            "The latest decisions from every node with its feed on."
          )
        }
      />

      <div className="grid-2">
        <Section
          title="Node health"
          panel
          flush
          actions={
            <Link to="/nodes">
              All nodes <ArrowRightIcon width={14} height={14} />
            </Link>
          }
          description={nodes.data && nodes.data.length > 0 ? `${online} of ${plural(nodes.data.length, "node")} online` : undefined}
        >
          {nodes.loading && !nodes.data ? (
            <div className="panel-body">
              <Loading label="Checking nodes" />
            </div>
          ) : (nodes.data ?? []).length === 0 ? (
            <EmptyState
              title="No nodes yet"
              icon={<NodesIcon />}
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
                  <div className="node-ident">
                    <span className="node-icon">
                      <NodesIcon />
                    </span>
                    <div>
                      <p className="node-name">{n.name}</p>
                      <p className="node-url wrap-anywhere">{n.url}</p>
                    </div>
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

        <Section
          title="Get set up"
          panel
          description={`${setup.filter((x) => x.done).length} of ${setup.length} done: the path from nothing to a governed agent.`}
        >
          <ol className="steps">
            {setup.map((step) => (
              <li key={step.to} className={step.done ? "is-done" : undefined}>
                <strong>
                  <Link to={step.to}>{step.label}</Link>
                  {step.done && <span className="sr-only"> (done)</span>}
                </strong>
                <span>{step.detail}</span>
              </li>
            ))}
          </ol>
        </Section>
      </div>

      <Section
        title="Latest decisions"
        actions={
          <Link to="/activity">
            Open live activity <ArrowRightIcon width={14} height={14} />
          </Link>
        }
      >
        <ErrorNotice error={activity.error} onRetry={activity.reload} />
        {activity.loading && !activity.data ? (
          <Loading label="Loading decisions" />
        ) : decisions.length === 0 ? (
          <EmptyState title="No decisions yet" icon={<ActivityIcon />}>
            Decisions appear here once an agent makes a tool call through a node whose decision feed is on.
          </EmptyState>
        ) : (
          <DecisionTable
            decisions={decisions.slice(0, LATEST)}
            caption={`The ${Math.min(LATEST, decisions.length)} most recent decisions`}
            onOpen={setOpen}
          />
        )}
      </Section>

      <DecisionDetail decision={open} onClose={() => setOpen(null)} />
    </Page>
  );
}
