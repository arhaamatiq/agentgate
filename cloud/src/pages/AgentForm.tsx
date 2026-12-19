import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { api, errorMessage } from "../api/client";
import type { Agent, AgentInput, IntegrationKind, Node, Policy, Project, Setup } from "../api/types";
import { useApp } from "../app/AppContext";
import { CheckIcon, WarnIcon } from "../components/icons";
import { Avatar, ErrorNotice, Field, FileTabs, Loading, LockedNotice, Page, SetupSteps, StepNumber } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useQuery } from "../hooks/useQuery";
import { splitError } from "../lib/errors";
import { AGENT_ID_PATTERN, slugify } from "../lib/format";
import {
  findIntegration,
  integrationName,
  integrationsOfKind,
  needsNode,
  reconcile,
  runsWithoutNode,
  unavailableReason,
  type Selection,
} from "../lib/registry";

// The registry kinds an agent record stores. Other kinds the registry may grow
// (memory, models, …) are not part of an agent yet, so they are not asked for.
const AGENT_KINDS = ["framework", "enforcement", "deployment"];
const NODE_KIND = "deployment";

const FIELD_LABELS: Record<string, string> = {
  project_id: "Project",
  name: "Name",
  agent_id: "Agent ID",
  task: "Task",
  framework: "Framework",
  enforcement: "Enforcement engine",
  deployment: "Deployment target",
  node_id: "Node",
  policy_id: "Policy",
};

export function AgentFormPage() {
  const { id } = useParams();
  const [params] = useSearchParams();
  const { canEdit } = useApp();
  const editing = id !== undefined;
  const title = editing ? "Edit agent" : "Connect agent";

  const projects = useQuery("projects", (s) => api.projects(s));
  const nodes = useQuery("nodes", (s) => api.nodes(s));
  const policies = useQuery("policies", (s) => api.policies(s));
  const agent = useQuery(`agent:${id ?? ""}`, (s) => (id ? api.agent(id, s) : Promise.resolve(null)));

  const error = projects.error ?? nodes.error ?? policies.error ?? agent.error;
  const ready = projects.data && nodes.data && policies.data && agent.data !== undefined;

  return (
    <Page
      title={title}
      crumbs={
        editing
          ? [
              { to: "/agents", label: "Agents" },
              { to: `/agents/${id}`, label: agent.data?.name ?? "Agent" },
            ]
          : [{ to: "/agents", label: "Agents" }]
      }
      description={
        editing
          ? undefined
          : "Pick the agent's framework, how its tool calls are enforced and where that runs. The preview shows exactly what to add to the agent."
      }
    >
      {!canEdit ? (
        <LockedNotice what={editing ? "edit this agent" : "connect an agent"} />
      ) : error ? (
        <ErrorNotice error={error} />
      ) : !ready ? (
        <Loading label="Loading" />
      ) : (
        <AgentForm
          key={id ?? "new"}
          agent={agent.data ?? null}
          projects={projects.data ?? []}
          nodes={nodes.data ?? []}
          policies={policies.data ?? []}
          defaultProject={params.get("project") ?? ""}
        />
      )}
    </Page>
  );
}

interface FormProps {
  agent: Agent | null;
  projects: Project[];
  nodes: Node[];
  policies: Policy[];
  defaultProject: string;
}

interface PreviewState {
  key: string;
  setup?: Setup;
  error?: unknown;
}

function AgentForm({ agent, projects, nodes, policies, defaultProject }: FormProps) {
  const { registry, announce } = useApp();
  const navigate = useNavigate();
  const kinds = registry.kinds.filter((k) => AGENT_KINDS.includes(k.id));

  const [selection, setSelection] = useState<Selection>(() => ({
    framework: agent?.framework ?? null,
    enforcement: agent?.enforcement ?? null,
    deployment: agent?.deployment ?? null,
  }));
  const [projectId, setProjectId] = useState(
    agent?.project_id ?? (projects.some((p) => p.id === defaultProject) ? defaultProject : projects.length === 1 ? (projects[0]?.id ?? "") : ""),
  );
  const [name, setName] = useState(agent?.name ?? "");
  const [agentId, setAgentId] = useState(agent?.agent_id ?? "");
  // Until the id is typed by hand it follows the name.
  const [agentIdEdited, setAgentIdEdited] = useState(agent !== null);
  const [task, setTask] = useState(agent?.task ?? "");
  const [nodeId, setNodeId] = useState(agent?.node_id ?? "");
  const [policyId, setPolicyId] = useState(agent?.policy_id ?? "");
  const [model, setModel] = useState(agent?.model ?? "");
  const [promptSha, setPromptSha] = useState(agent?.prompt_sha ?? "");
  const [toolsSha, setToolsSha] = useState(agent?.tools_sha ?? "");
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [attempt, setAttempt] = useState(0);
  const summaryRef = useRef<HTMLDivElement>(null);

  const nodeNeeded = needsNode(registry, selection);
  const inProcess = runsWithoutNode(registry, selection);

  const input: AgentInput = {
    project_id: projectId || undefined,
    name: name.trim() || undefined,
    agent_id: agentId.trim(),
    task: task.trim(),
    framework: selection.framework ?? "",
    enforcement: selection.enforcement ?? "",
    deployment: nodeNeeded ? (selection.deployment ?? null) : null,
    node_id: nodeNeeded && nodeId ? nodeId : null,
    policy_id: policyId || null,
    model: model.trim() || undefined,
    prompt_sha: promptSha.trim() || undefined,
    tools_sha: toolsSha.trim() || undefined,
  };

  const pick = (kind: string, id: string) => {
    let next = reconcile(registry, { ...selection, [kind]: id }, kind);
    if (runsWithoutNode(registry, next)) next = { ...next, [NODE_KIND]: null };
    // Tell screen-reader users when one choice changed another.
    for (const k of kinds) {
      if (k.id === kind || next[k.id] === selection[k.id]) continue;
      const picked = findIntegration(registry, id)?.name ?? id;
      announce(
        next[k.id]
          ? `${k.name} set to ${integrationName(registry, next[k.id])}, the only one ${picked} supports.`
          : `${k.name} cleared: it does not apply with ${picked}.`,
      );
    }
    setSelection(next);
    setErrors((e) => ({ ...e, [kind]: "" }));
  };

  // ---- live configuration preview ----
  const canPreview =
    input.framework !== "" &&
    input.enforcement !== "" &&
    (!nodeNeeded || input.deployment !== null) &&
    AGENT_ID_PATTERN.test(input.agent_id);
  const previewKey = canPreview ? JSON.stringify(input) : "";
  const [preview, setPreview] = useState<PreviewState>({ key: "" });
  useEffect(() => {
    if (previewKey === "") return;
    const ctrl = new AbortController();
    // Debounced: one request once typing pauses, not one per keystroke.
    const timer = window.setTimeout(() => {
      api.setupPreview(JSON.parse(previewKey) as AgentInput, ctrl.signal).then(
        (setup) => {
          if (!ctrl.signal.aborted) setPreview({ key: previewKey, setup });
        },
        (error: unknown) => {
          if (!ctrl.signal.aborted) setPreview((prev) => ({ key: previewKey, setup: prev.setup, error }));
        },
      );
    }, 400);
    return () => {
      window.clearTimeout(timer);
      ctrl.abort();
    };
  }, [previewKey]);

  // ---- submit ----
  const save = useAction(async () => {
    const saved = agent ? await api.updateAgent(agent.id, input) : await api.createAgent(input);
    announce(agent ? "Agent saved." : `Agent ${saved.name} connected.`, { toast: true });
    navigate(`/agents/${saved.id}`);
  });
  const server = splitError(save.error, FIELD_LABELS);

  const validate = (): Record<string, string> => {
    const e: Record<string, string> = {};
    for (const k of kinds) {
      if (k.id === NODE_KIND && !nodeNeeded) continue;
      if (!selection[k.id]) e[k.id] = `Choose ${article(k.name)} ${k.name.toLowerCase()}.`;
    }
    if (!projectId) e.project_id = "Choose the project this agent belongs to.";
    if (name.trim() === "") e.name = "Give the agent a name.";
    else if (name.trim().length > 80) e.name = "Use 80 characters or fewer.";
    if (!AGENT_ID_PATTERN.test(agentId.trim())) {
      e.agent_id = "Use lowercase letters, digits, hyphens or underscores, starting with a letter or digit (63 at most).";
    }
    return e;
  };

  const submit = (ev: FormEvent) => {
    ev.preventDefault();
    if (save.pending) return;
    const found = validate();
    setErrors(found);
    setAttempt((n) => n + 1);
    if (Object.keys(found).length === 0) void save.run();
  };

  const problems = Object.entries({ ...server.fields, ...errors }).filter(([, msg]) => msg);
  // After a failed submit, put focus on the list of what to fix.
  useEffect(() => {
    if (attempt > 0 && summaryRef.current) summaryRef.current.focus();
  }, [attempt]);

  const err = (field: string): string | undefined => errors[field] || server.fields[field] || undefined;
  const summaryNames = kinds
    .filter((k) => !(k.id === NODE_KIND && inProcess))
    .map((k) => (selection[k.id] ? integrationName(registry, selection[k.id]) : `No ${k.name.toLowerCase()} yet`));

  return (
    <div className="connect">
      <form className="connect-form" onSubmit={submit} noValidate aria-label={agent ? "Edit agent" : "Connect agent"}>
        {problems.length > 0 && (
          <div className="notice notice-error" role="alert" tabIndex={-1} ref={summaryRef}>
            <WarnIcon />
            <div>
              <p>
                <strong>{problems.length === 1 ? "One thing needs fixing:" : `${problems.length} things need fixing:`}</strong>
              </p>
              <ul>
                {problems.map(([field, msg]) => (
                  <li key={field}>{msg}</li>
                ))}
              </ul>
            </div>
          </div>
        )}

        {kinds.map((kind, i) => (
          <ChoiceGroup
            key={kind.id}
            step={i + 1}
            kind={kind}
            selection={selection}
            error={err(kind.id)}
            groupReason={
              kind.id === NODE_KIND && inProcess
                ? `Not needed: ${inProcess.name} runs inside the agent's own process.`
                : null
            }
            onPick={pick}
          />
        ))}

        <fieldset className="form-section">
          <legend>
            <StepNumber n={kinds.length + 1} />
            Agent
          </legend>
          {projects.length === 0 ? (
            <div className="notice">
              <p>
                There are no projects yet. <Link to="/projects">Create a project</Link> first, then come back here.
              </p>
            </div>
          ) : (
            <Field label="Project" error={err("project_id")} required>
              {(c) => (
                <select {...c} value={projectId} onChange={(e) => setProjectId(e.target.value)}>
                  <option value="">Choose a project</option>
                  {projects.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name}
                    </option>
                  ))}
                </select>
              )}
            </Field>
          )}
          <Field label="Name" error={err("name")} required>
            {(c) => (
              <input
                {...c}
                type="text"
                maxLength={80}
                value={name}
                onChange={(e) => {
                  setName(e.target.value);
                  if (!agentIdEdited) setAgentId(slugify(e.target.value));
                }}
              />
            )}
          </Field>
          <Field
            label="Agent ID"
            error={err("agent_id")}
            required
            hint="The identity the agent presents to the gateway. Lowercase letters, digits, hyphens and underscores."
          >
            {(c) => (
              <input
                {...c}
                type="text"
                className="mono"
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
                maxLength={63}
                value={agentId}
                onChange={(e) => {
                  setAgentId(e.target.value);
                  setAgentIdEdited(true);
                }}
              />
            )}
          </Field>
          <Field
            label="Task"
            error={err("task")}
            optional
            hint="What the agent is for, in a sentence. The LLM judge reads it when a call is ambiguous."
          >
            {(c) => <textarea {...c} rows={2} value={task} onChange={(e) => setTask(e.target.value)} />}
          </Field>
          {nodeNeeded && (
            <Field
              label="Node"
              error={err("node_id")}
              optional
              hint={
                nodes.length === 0 ? (
                  <>
                    No nodes are registered yet. You can <Link to="/nodes">register a gateway</Link> and assign it later.
                  </>
                ) : (
                  "The gateway this agent's tool calls go through."
                )
              }
            >
              {(c) => (
                <select {...c} value={nodeId} onChange={(e) => setNodeId(e.target.value)}>
                  <option value="">No node yet</option>
                  {nodes.map((n) => (
                    <option key={n.id} value={n.id}>
                      {n.name} ({integrationName(registry, n.deployment)})
                    </option>
                  ))}
                </select>
              )}
            </Field>
          )}
          <Field
            label="Policy"
            error={err("policy_id")}
            optional
            hint={
              policies.length === 0 ? (
                <>
                  No policies exist yet. You can <Link to="/policies/new">write one</Link> and assign it later.
                </>
              ) : (
                "What the agent is allowed to do. Calls outside it are blocked."
              )
            }
          >
            {(c) => (
              <select {...c} value={policyId} onChange={(e) => setPolicyId(e.target.value)}>
                <option value="">No policy yet</option>
                {policies.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
            )}
          </Field>
          <Field
            label="Model"
            error={err("model")}
            optional
            hint="Optional version pin for earned autonomy (Tenure). Changing the model, prompt hash, tools hash or policy resets qualification evidence."
          >
            {(c) => (
              <input
                {...c}
                type="text"
                className="mono"
                maxLength={120}
                placeholder="e.g. gpt-4.1-mini"
                value={model}
                onChange={(e) => setModel(e.target.value)}
              />
            )}
          </Field>
          <Field label="Prompt hash" error={err("prompt_sha")} optional hint="Identifier or digest of the agent's system prompt.">
            {(c) => (
              <input
                {...c}
                type="text"
                className="mono"
                maxLength={128}
                value={promptSha}
                onChange={(e) => setPromptSha(e.target.value)}
              />
            )}
          </Field>
          <Field label="Tools hash" error={err("tools_sha")} optional hint="Identifier or digest of the agent's tool schemas.">
            {(c) => (
              <input
                {...c}
                type="text"
                className="mono"
                maxLength={128}
                value={toolsSha}
                onChange={(e) => setToolsSha(e.target.value)}
              />
            )}
          </Field>
        </fieldset>

        <ErrorNotice error={server.general} />
        <div className="form-actions">
          <Link className="btn" to={agent ? `/agents/${agent.id}` : "/agents"}>
            Cancel
          </Link>
          <button type="submit" className="btn btn-primary" disabled={save.pending}>
            {save.pending ? "Working…" : agent ? "Save changes" : "Connect agent"}
          </button>
        </div>
      </form>

      <ConfigurationPreview
        summary={summaryNames.join(" · ")}
        canPreview={canPreview}
        loading={canPreview && preview.key !== previewKey}
        preview={preview}
      />
    </div>
  );
}

function article(word: string): string {
  return /^[aeiou]/i.test(word) ? "an" : "a";
}

interface ChoiceGroupProps {
  step: number;
  kind: IntegrationKind;
  selection: Selection;
  error?: string;
  /** Set when no option of this kind applies to the rest of the selection. */
  groupReason: string | null;
  onPick: (kind: string, id: string) => void;
}

/** One registry kind as a group of radio cards. Options that cannot be picked say why. */
function ChoiceGroup({ step, kind, selection, error, groupReason, onPick }: ChoiceGroupProps) {
  const { registry } = useApp();
  const base = useId();
  const options = integrationsOfKind(registry, kind.id);
  const described = [kind.description ? `${base}-help` : null, error ? `${base}-error` : null].filter(Boolean).join(" ");
  return (
    <fieldset className="form-section choice-group" aria-describedby={described || undefined}>
      <legend>
        <StepNumber n={step} />
        {kind.name}
      </legend>
      {kind.description && (
        <p className="choice-help" id={`${base}-help`}>
          {kind.description}
        </p>
      )}
      <div className="choice-grid">
        {options.map((opt) => {
          const reason = groupReason ?? unavailableReason(registry, selection, opt);
          const checked = selection[kind.id] === opt.id;
          const id = `${base}-${opt.id}`;
          return (
            <div key={opt.id} className={`choice${checked ? " is-checked" : ""}${reason ? " is-disabled" : ""}`}>
              <input
                type="radio"
                id={id}
                name={`${base}-${kind.id}`}
                value={opt.id}
                checked={checked}
                disabled={reason !== null}
                onChange={() => onPick(kind.id, opt.id)}
                aria-describedby={`${id}-summary${reason ? ` ${id}-reason` : ""}`}
              />
              <div className="choice-body">
                <span className="choice-top">
                  <Avatar name={opt.name} id={opt.id} />
                  <span>
                    <label htmlFor={id}>{opt.name}</label>
                    {opt.vendor && <span className="choice-vendor block">{opt.vendor}</span>}
                  </span>
                  {checked && <CheckIcon className="choice-check" />}
                </span>
                <p className="choice-summary" id={`${id}-summary`}>
                  {opt.summary}
                </p>
                {reason && (
                  <p className="choice-reason" id={`${id}-reason`}>
                    {reason}
                  </p>
                )}
              </div>
            </div>
          );
        })}
      </div>
      {error && (
        <p className="field-error" id={`${base}-error`}>
          <WarnIcon /> {error}
        </p>
      )}
    </fieldset>
  );
}

interface PreviewProps {
  summary: string;
  canPreview: boolean;
  loading: boolean;
  preview: PreviewState;
}

function ConfigurationPreview({ summary, canPreview, loading, preview }: PreviewProps) {
  const headingId = useId();
  const setup = canPreview ? preview.setup : undefined;
  return (
    <aside className="connect-preview" aria-labelledby={headingId}>
      <div className="preview-head">
        <h2 id={headingId}>Configuration preview</h2>
        {canPreview && !loading && !preview.error && setup && <span className="badge badge-allow">Ready</span>}
      </div>
      <p className="preview-summary" data-testid="preview-summary">
        {summary}
      </p>
      {!canPreview ? (
        <p className="muted">
          Choose a framework, an enforcement engine and (for a gateway) a deployment target, then enter an agent ID. The
          files to add to the agent appear here.
        </p>
      ) : (
        <>
          <p className="muted" role="status">
            {loading ? "Updating preview…" : preview.error ? "" : "Generated for this selection. Nothing is saved until you connect the agent."}
          </p>
          {!loading && preview.error ? (
            <div className="notice notice-error">
              <WarnIcon />
              <p>Preview unavailable: {errorMessage(preview.error)}</p>
            </div>
          ) : null}
          {setup && (
            <div aria-busy={loading}>
              <SetupSteps steps={setup.steps} />
              <FileTabs label="Generated files" files={setup.files} />
            </div>
          )}
        </>
      )}
    </aside>
  );
}
