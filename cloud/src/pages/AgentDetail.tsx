import { useState, type ReactNode } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api } from "../api/client";
import type { CategoryConfig, Decision, Qualification } from "../api/types";
import { useApp } from "../app/AppContext";
import { DecisionDetail, DecisionTable } from "../components/decisions";
import {
  ActivityIcon,
  ArrowRightIcon,
  EditIcon,
  LockIcon,
  PlusIcon,
  RefreshIcon,
  ShieldIcon,
  TrashIcon,
  UnlockIcon,
} from "../components/icons";
import {
  Avatar,
  DefinitionList,
  EmptyState,
  ErrorNotice,
  Field,
  FileTabs,
  FormDialog,
  Loading,
  Meter,
  NodeStatusBadge,
  Page,
  Section,
  SetupSteps,
  TableScroll,
  Tag,
  TierBadge,
} from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useQuery } from "../hooks/useQuery";
import { findIntegration, integrationName } from "../lib/registry";

const RECENT = 20;

function progressRatio(q: Qualification): number {
  if (q.tier === "frozen") return 0;
  if (q.tier === "autonomous") {
    if (q.revocation_threshold <= 0) return 0;
    return Math.max(0, Math.min(1, q.revocation_log_e / q.revocation_threshold));
  }
  if (q.promotion_threshold <= 0) return 0;
  return Math.max(0, Math.min(1, q.promotion_log_e / q.promotion_threshold));
}

export function AgentDetailPage() {
  const { id = "" } = useParams();
  const { canEdit, registry, announce } = useApp();
  const navigate = useNavigate();
  const agent = useQuery(`agent:${id}`, (s) => api.agent(id, s));
  const setup = useQuery(`agent-setup:${id}`, (s) => api.agentSetup(id, s));
  const quals = useQuery(`agent-quals:${id}`, (s) => api.qualifications(id, s));
  const projects = useQuery("projects", (s) => api.projects(s));
  const nodes = useQuery("nodes", (s) => api.nodes(s));
  const policies = useQuery("policies", (s) => api.policies(s));
  const gatewayId = agent.data?.agent_id;
  const recent = useQuery(`agent-activity:${gatewayId ?? ""}`, (s) =>
    gatewayId ? api.activity({ agent: gatewayId, limit: RECENT }, s) : Promise.resolve({ decisions: [], sources: [] }),
  );
  const [open, setOpen] = useState<Decision | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [addingCat, setAddingCat] = useState(false);
  const [newCat, setNewCat] = useState("");
  const [newEps, setNewEps] = useState("0.05");
  const [newAuditRate, setNewAuditRate] = useState("0.10");
  const [newTools, setNewTools] = useState("");
  const [newFrozen, setNewFrozen] = useState(false);
  const [catError, setCatError] = useState<string | undefined>(undefined);

  const remove = useAction(async () => {
    await api.deleteAgent(id);
    announce(`Agent ${agent.data?.name ?? ""} deleted.`, { toast: true });
    navigate("/agents");
  });

  const saveCategories = useAction(async (nextCats: CategoryConfig[], message: string) => {
    await api.setCategories(id, {
      alpha: quals.data?.alpha ?? 0.05,
      risk_hold_threshold: quals.data?.risk_hold_threshold ?? 0,
      categories: nextCats,
    });
    quals.reload();
    announce(message, { toast: true });
  });

  const currentSpecs = (): CategoryConfig[] =>
    (quals.data?.categories ?? []).map((c) => ({
      category: c.category,
      eps: c.eps,
      frozen: c.frozen,
      audit_rate: c.audit_rate,
      tools: c.tools,
    }));

  const submitAddCategory = async () => {
    const name = newCat.trim();
    const eps = Number.parseFloat(newEps);
    const auditRate = Number.parseFloat(newAuditRate);
    if (!/^[a-z0-9][a-z0-9_.-]{0,62}$/.test(name)) {
      setCatError("Use lowercase letters, digits, hyphens, dots or underscores.");
      return;
    }
    if (!Number.isFinite(eps) || eps <= 0 || eps >= 0.5) {
      setCatError("Target error rate must be between 0 and 0.5.");
      return;
    }
    if (!Number.isFinite(auditRate) || auditRate < 0 || auditRate > 1) {
      setCatError("Audit rate must be between 0 and 1.");
      return;
    }
    setCatError(undefined);
    const tools = newTools
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const next = [...currentSpecs().filter((c) => c.category !== name), { category: name, eps, frozen: newFrozen, audit_rate: auditRate, tools }];
    await saveCategories.run(next, `Category ${name} saved.`);
    setAddingCat(false);
    setNewCat("");
    setNewTools("");
    setNewFrozen(false);
  };

  const toggleFreeze = (q: Qualification) => {
    const next = currentSpecs().map((c) => (c.category === q.category ? { ...c, frozen: !q.frozen } : c));
    void saveCategories.run(next, q.frozen ? `Category ${q.category} unfrozen.` : `Category ${q.category} frozen.`);
  };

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
              ...(a.model ? ([["Model", <span className="mono">{a.model}</span>]] as [string, ReactNode][]) : []),
              ...(a.prompt_sha
                ? ([["Prompt hash", <span className="mono wrap-anywhere">{a.prompt_sha}</span>]] as [string, ReactNode][])
                : []),
              ...(a.tools_sha
                ? ([["Tools hash", <span className="mono wrap-anywhere">{a.tools_sha}</span>]] as [string, ReactNode][])
                : []),
            ]}
          />
        </Section>
      </div>

      <Section
        title="Earned autonomy"
        description={
          quals.data ? (
            <>
              Version key <span className="mono wrap-anywhere">{quals.data.version_key}</span>. Changing the model,
              prompt, tools or assigned policy starts evidence over.
            </>
          ) : (
            "Anytime-valid category qualification (Tenure)."
          )
        }
        actions={
          canEdit ? (
            <button
              type="button"
              className="btn btn-small"
              onClick={() => {
                setCatError(undefined);
                saveCategories.reset();
                setAddingCat(true);
              }}
            >
              <PlusIcon /> Add category
            </button>
          ) : undefined
        }
      >
        <ErrorNotice error={quals.error ?? saveCategories.error} onRetry={quals.reload} />
        {quals.loading && !quals.data ? (
          <Loading label="Loading qualifications" />
        ) : (quals.data?.categories.length ?? 0) === 0 ? (
          <EmptyState title="No autonomy categories declared" icon={<ShieldIcon />}>
            Declare state-changing categories to require human approval until independent verification evidence meets
            the error target.
          </EmptyState>
        ) : (
          <TableScroll label={`Earned autonomy qualifications for ${a.name}`}>
            <table className="table">
              <caption className="sr-only">Earned autonomy categories and evidence for {a.name}</caption>
              <thead>
                <tr>
                  <th scope="col">Category</th>
                  <th scope="col">Standing</th>
                  <th scope="col" className="num">
                    Target error
                  </th>
                  <th scope="col" className="num">
                    Evidence
                  </th>
                  <th scope="col">Threshold progress</th>
                  {canEdit && (
                    <th scope="col">
                      <span className="sr-only">Actions</span>
                    </th>
                  )}
                </tr>
              </thead>
              <tbody>
                {(quals.data?.categories ?? []).map((q) => {
                  const ratio = progressRatio(q);
                  const isAuto = q.tier === "autonomous";
                  const num = isAuto ? `${q.audit_k}/${q.audit_n} audit` : `${q.k}/${q.n} shadow`;
                  const logText = isAuto
                    ? `revocation log-e ${q.revocation_log_e.toFixed(2)} / ${q.revocation_threshold.toFixed(2)}`
                    : q.tier === "frozen"
                      ? "Frozen by operator"
                      : `log-e ${q.promotion_log_e.toFixed(2)} / ${q.promotion_threshold.toFixed(2)}`;
                  return (
                    <tr key={q.category}>
                      <td className="mono">{q.category}</td>
                      <td>
                        <TierBadge tier={q.tier} />
                      </td>
                      <td className="num mono">{(q.eps * 100).toFixed(1)}%</td>
                      <td className="num mono nowrap">{num}</td>
                      <td>
                        <div style={{ minWidth: 150 }}>
                          <Meter value={ratio} kind={isAuto ? "block" : undefined} />
                          <span className="small muted">{logText}</span>
                        </div>
                      </td>
                      {canEdit && (
                        <td className="row-action">
                          <button
                            type="button"
                            className="btn btn-small btn-ghost"
                            disabled={saveCategories.pending}
                            onClick={() => toggleFreeze(q)}
                          >
                            {q.frozen ? <UnlockIcon width={14} height={14} /> : <LockIcon width={14} height={14} />}
                            {q.frozen ? "Unfreeze" : "Freeze"}
                          </button>
                        </td>
                      )}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </TableScroll>
        )}
      </Section>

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
        open={addingCat}
        title="Add autonomy category"
        submitLabel="Save category"
        pending={saveCategories.pending}
        error={saveCategories.error}
        onSubmit={() => void submitAddCategory()}
        onClose={() => setAddingCat(false)}
      >
        <Field
          label="Category name"
          error={catError}
          required
          hint="Matches a tool name or a mapped category in the agent's policy."
        >
          {(c) => (
            <input
              {...c}
              type="text"
              className="mono"
              placeholder="e.g. standard_renewal"
              value={newCat}
              onChange={(e) => setNewCat(e.target.value)}
            />
          )}
        </Field>
        <Field label="Target error rate (eps)" required hint="Maximum allowed error rate, e.g. 0.05 for 5%.">
          {(c) => <input {...c} type="text" className="mono" value={newEps} onChange={(e) => setNewEps(e.target.value)} />}
        </Field>
        <Field label="Post-graduation audit rate" required hint="Share of autonomous calls sampled for audit (0 to 1).">
          {(c) => (
            <input {...c} type="text" className="mono" value={newAuditRate} onChange={(e) => setNewAuditRate(e.target.value)} />
          )}
        </Field>
        <Field label="Mapped tools" optional hint="Comma-separated tool names belonging to this category.">
          {(c) => (
            <input
              {...c}
              type="text"
              className="mono"
              placeholder="renew_access, extend_access"
              value={newTools}
              onChange={(e) => setNewTools(e.target.value)}
            />
          )}
        </Field>
        <label className="checkbox-row">
          <input type="checkbox" checked={newFrozen} onChange={(e) => setNewFrozen(e.target.checked)} />
          <span>Freeze category (always require human approval; never graduate)</span>
        </label>
      </FormDialog>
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
