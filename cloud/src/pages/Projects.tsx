import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import type { Agent, Project } from "../api/types";
import { useApp } from "../app/AppContext";
import { PlusIcon } from "../components/icons";
import { EmptyState, ErrorNotice, Field, FormDialog, Loading, Page } from "../components/ui";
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
  return (
    <li className="card project-card">
      <h2>
        <Link to={`/projects/${project.id}`}>{project.name}</Link>
      </h2>
      <p className="card-meta">
        {plural(agents.length, "agent")} · {plural(nodes.size, "node")}
      </p>
      {project.description && <p className="card-description">{project.description}</p>}
      {agents.length > 0 ? (
        <ul className="agent-lines">
          {agents.map((a) => (
            <li key={a.id}>
              <Link to={`/agents/${a.id}`}>{a.name}</Link>
              <span className="muted">{integrationName(registry, a.framework)}</span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="muted">No agents connected yet.</p>
      )}
    </li>
  );
}

export function ProjectsPage() {
  const { canEdit, announce } = useApp();
  const projects = useQuery("projects", (s) => api.projects(s));
  const agents = useQuery("agents", (s) => api.agents(undefined, s));
  const [creating, setCreating] = useState(false);
  const [dialogKey, setDialogKey] = useState(0);

  const openCreate = () => {
    setDialogKey((k) => k + 1); // a fresh, empty form every time
    setCreating(true);
  };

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
        <EmptyState title="No projects yet">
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
          announce(`Project ${p.name} created.`);
          projects.reload();
        }}
      />
    </Page>
  );
}
