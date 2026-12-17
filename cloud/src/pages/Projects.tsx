import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api } from "../api/client";
import type { Agent, Project } from "../api/types";
import { useApp } from "../app/AppContext";
import { AgentsIcon, NodesIcon, PlusIcon, ProjectsIcon } from "../components/icons";
import { Avatar, EmptyState, ErrorNotice, Field, FormDialog, Loading, Page, Tag } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useQuery } from "../hooks/useQuery";
import { splitError } from "../lib/errors";
import { plural } from "../lib/format";
import { integrationName } from "../lib/registry";

interface ProjectDialogProps {
  open: boolean;
  project?: Project;
  onClose: () => void;
  onSaved: (project: Project) => void;
}

/** Create a project, or edit one when `project` is given. */
export function ProjectDialog({ open, project, onClose, onSaved }: ProjectDialogProps) {
  const [name, setName] = useState(project?.name ?? "");
  const [description, setDescription] = useState(project?.description ?? "");
  const [nameError, setNameError] = useState<string | undefined>(undefined);
  const action = useAction(async () => {
    setNameError(undefined);
    const trimmed = name.trim();
    if (trimmed === "") {
      setNameError("Give the project a name.");
      return;
    }
    const input = { name: trimmed, description: description.trim() };
    const saved = project ? await api.updateProject(project.id, input) : await api.createProject(input);
    onSaved(saved);
  });
  const { fields, general } = splitError(action.error, { name: "Name", description: "Description" });
  return (
    <FormDialog
      open={open}
      title={project ? "Edit project" : "New project"}
      submitLabel={project ? "Save changes" : "Create project"}
      pending={action.pending}
      error={general}
      onSubmit={() => void action.run()}
      onClose={onClose}
    >
      <Field label="Name" error={nameError ?? fields.name} required>
        {(c) => <input {...c} type="text" maxLength={80} value={name} onChange={(e) => setName(e.target.value)} />}
      </Field>
      <Field label="Description" error={fields.description} optional hint="What this group of agents is for.">
        {(c) => <textarea {...c} rows={3} value={description} onChange={(e) => setDescription(e.target.value)} />}
      </Field>
    </FormDialog>
  );
}

function ProjectCard({ project, agents }: { project: Project; agents: Agent[] }) {
  const { registry } = useApp();
  const nodes = new Set(agents.map((a) => a.node_id).filter((id): id is string => !!id));
  const frameworks = [...new Set(agents.map((a) => a.framework))];
  return (
    <li className="card card-link project-card">
      <div className="card-head">
        <Avatar name={project.name} id={project.id} size={36} />
        <div>
          <h2>
            <Link to={`/projects/${project.id}`}>{project.name}</Link>
          </h2>
          <p className="card-meta">
            {plural(agents.length, "agent")} · {plural(nodes.size, "node")}
          </p>
        </div>
      </div>
      {project.description && <p className="card-description">{project.description}</p>}
      {agents.length > 0 ? (
        <ul className="agent-lines" aria-label={`Agents in ${project.name}`}>
          {agents.slice(0, 4).map((a) => (
            <li key={a.id}>
              <span className="name-cell">
                <Avatar name={a.name} id={a.agent_id} size={22} />
                <Link to={`/agents/${a.id}`}>{a.name}</Link>
              </span>
              <span className="mono muted small">{a.agent_id}</span>
            </li>
          ))}
          {agents.length > 4 && <li className="muted small">and {plural(agents.length - 4, "more agent")}</li>}
        </ul>
      ) : (
        <p className="muted small">No agents connected yet.</p>
      )}
      <div className="card-foot">
        <span className="tag-row">
          {frameworks.length > 0 ? (
            frameworks.map((f) => (
              <Tag key={f} tone="violet">
                {integrationName(registry, f)}
              </Tag>
            ))
          ) : (
            <Tag tone="neutral">Empty</Tag>
          )}
        </span>
        <span className="inline-row muted small">
          <AgentsIcon width={14} height={14} /> {agents.length}
          <NodesIcon width={14} height={14} /> {nodes.size}
        </span>
      </div>
    </li>
  );
}

export function ProjectsPage() {
  const { canEdit, announce } = useApp();
  const projects = useQuery("projects", (s) => api.projects(s));
  const agents = useQuery("agents", (s) => api.agents(undefined, s));
  const [creating, setCreating] = useState(false);
  const [dialogKey, setDialogKey] = useState(0);
  const [params, setParams] = useSearchParams();

  const openCreate = () => {
    setDialogKey((k) => k + 1); // a fresh, empty form every time
    setCreating(true);
  };

  // ?new=1 (from the command palette) opens the form straight away, then leaves the address.
  const wantsNew = params.get("new") === "1";
  const [seenNew, setSeenNew] = useState(false);
  if (wantsNew !== seenNew) {
    setSeenNew(wantsNew);
    if (wantsNew && canEdit) {
      setDialogKey((k) => k + 1);
      setCreating(true);
    }
  }
  useEffect(() => {
    if (wantsNew) setParams({}, { replace: true });
  }, [wantsNew, setParams]);

  return (
    <Page
      title="Projects"
      description="A project groups the agents that work on one thing."
      actions={
        canEdit ? (
          <button type="button" className="btn btn-primary" onClick={openCreate}>
            <PlusIcon /> New project
          </button>
        ) : undefined
      }
    >
      <ErrorNotice error={projects.error ?? agents.error} onRetry={projects.reload} />
      {!projects.data ? (
        projects.loading && <Loading label="Loading projects" />
      ) : projects.data.length === 0 ? (
        <EmptyState title="No projects yet" icon={<ProjectsIcon />}>
          {canEdit
            ? "Create a project, then connect the agents that belong to it."
            : "Nothing has been set up in this workspace yet."}
        </EmptyState>
      ) : (
        <ul className="card-grid">
          {projects.data.map((p) => (
            <ProjectCard key={p.id} project={p} agents={(agents.data ?? []).filter((a) => a.project_id === p.id)} />
          ))}
        </ul>
      )}

      <ProjectDialog
        key={dialogKey}
        open={creating}
        onClose={() => setCreating(false)}
        onSaved={(p) => {
          setCreating(false);
          announce(`Project ${p.name} created.`, { toast: true });
          projects.reload();
        }}
      />
    </Page>
  );
}
