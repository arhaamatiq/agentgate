import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api } from "../api/client";
import { useApp } from "../app/AppContext";
import { PlusIcon } from "../components/icons";
import { EmptyState, ErrorNotice, FormDialog, Loading, Page, Section, TableScroll } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useQuery } from "../hooks/useQuery";
import { withConflictHint } from "../lib/errors";
import { integrationName } from "../lib/registry";
import { ProjectDialog } from "./Projects";

export function ProjectDetailPage() {
  const { id = "" } = useParams();
  const { canEdit, registry, announce } = useApp();
  const navigate = useNavigate();
  const project = useQuery(`project:${id}`, (s) => api.project(id, s));
  const agents = useQuery(`agents:${id}`, (s) => api.agents(id, s));
  const nodes = useQuery("nodes", (s) => api.nodes(s));
  const [editing, setEditing] = useState(false);
  const [editKey, setEditKey] = useState(0);
  const [deleting, setDeleting] = useState(false);
  const remove = useAction(async () => {
    await api.deleteProject(id);
    announce(`Project ${project.data?.name ?? ""} deleted.`);
    navigate("/projects");
  });

  if (!project.data) {
    return (
      <Page title="Project" back={{ to: "/projects", label: "Projects" }}>
        <ErrorNotice error={project.error} onRetry={project.reload} />
        {project.loading && <Loading label="Loading project" />}
      </Page>
    );
  }
  const p = project.data;
  const list = agents.data ?? [];
  const nodeName = (nodeId: string | null) => (nodeId ? (nodes.data ?? []).find((n) => n.id === nodeId)?.name ?? "—" : "—");

  return (
    <Page
      title={p.name}
      description={p.description || undefined}
      back={{ to: "/projects", label: "Projects" }}
      actions={
        canEdit ? (
          <>
            <button
              type="button"
              className="btn"
              onClick={() => {
                setEditKey((k) => k + 1);
                setEditing(true);
              }}
            >
              Edit
            </button>
            <button
              type="button"
              className="btn btn-danger-quiet"
              onClick={() => {
                remove.reset();
                setDeleting(true);
              }}
            >
              Delete
            </button>
            <Link className="btn btn-primary" to={`/agents/new?project=${encodeURIComponent(p.id)}`}>
              <PlusIcon /> Connect agent
            </Link>
          </>
        ) : undefined
      }
    >
      <Section title="Agents">
        <ErrorNotice error={agents.error} onRetry={agents.reload} />
        {agents.loading && !agents.data ? (
          <Loading label="Loading agents" />
        ) : list.length === 0 ? (
          <EmptyState
            title="No agents in this project"
            action={
              canEdit ? (
                <Link className="btn btn-primary" to={`/agents/new?project=${encodeURIComponent(p.id)}`}>
                  Connect agent
                </Link>
              ) : undefined
            }
          >
            Connect an agent to put its tool calls behind an AgentGate policy.
          </EmptyState>
        ) : (
          <TableScroll label={`Agents in ${p.name}`}>
            <table className="table">
              <caption className="sr-only">Agents in {p.name}</caption>
              <thead>
                <tr>
                  <th scope="col">Name</th>
                  <th scope="col">Agent ID</th>
                  <th scope="col">Framework</th>
                  <th scope="col">Enforcement</th>
                  <th scope="col">Node</th>
                </tr>
              </thead>
              <tbody>
                {list.map((a) => (
                  <tr key={a.id}>
                    <th scope="row">
                      <Link to={`/agents/${a.id}`}>{a.name}</Link>
                    </th>
                    <td className="mono">{a.agent_id}</td>
                    <td>{integrationName(registry, a.framework)}</td>
                    <td>{integrationName(registry, a.enforcement)}</td>
                    <td>{nodeName(a.node_id)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableScroll>
        )}
      </Section>

      <ProjectDialog
        key={editKey}
        open={editing}
        project={p}
        onClose={() => setEditing(false)}
        onSaved={() => {
          setEditing(false);
          announce("Project saved.");
          project.reload();
        }}
      />
      <FormDialog
        open={deleting}
        title="Delete project"
        submitLabel="Delete project"
        danger
        pending={remove.pending}
        error={withConflictHint(
          remove.error,
          "This project still has agents. Delete its agents first, then delete the project.",
        )}
        onSubmit={() => void remove.run()}
        onClose={() => setDeleting(false)}
      >
        <p>
          Delete <strong>{p.name}</strong>? This cannot be undone.
        </p>
      </FormDialog>
    </Page>
  );
}
