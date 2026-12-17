import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api } from "../api/client";
import { useApp } from "../app/AppContext";
import { AgentsIcon, EditIcon, TrashIcon } from "../components/icons";
import {
  Avatar,
  CodeFile,
  DefinitionList,
  EmptyState,
  ErrorNotice,
  FormDialog,
  Loading,
  Page,
  Section,
  Tag,
} from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useQuery } from "../hooks/useQuery";
import { withConflictHint } from "../lib/errors";
import { plural } from "../lib/format";
import { operationTone, type Tone } from "../lib/stats";

function Chips({ values, empty, tone }: { values: string[]; empty: string; tone?: (v: string) => Tone }) {
  if (values.length === 0) return <span className="muted">{empty}</span>;
  return (
    <span className="chip-row">
      {values.map((v) => (
        <Tag key={v} mono dot={tone !== undefined} tone={tone ? tone(v) : "neutral"}>
          {v}
        </Tag>
      ))}
    </span>
  );
}

export function PolicyDetailPage() {
  const { id = "" } = useParams();
  const { canEdit, announce } = useApp();
  const navigate = useNavigate();
  const policy = useQuery(`policy:${id}`, (s) => api.policy(id, s));
  const yaml = useQuery(`policy-yaml:${id}`, (s) => api.policyYaml(id, s));
  const agents = useQuery("agents", (s) => api.agents(undefined, s));
  const [deleting, setDeleting] = useState(false);
  const remove = useAction(async () => {
    await api.deletePolicy(id);
    announce(`Policy ${policy.data?.name ?? ""} deleted.`, { toast: true });
    navigate("/policies");
  });

  if (!policy.data) {
    return (
      <Page title="Policy" crumbs={[{ to: "/policies", label: "Policies" }]}>
        <ErrorNotice error={policy.error} onRetry={policy.reload} />
        {policy.loading && <Loading label="Loading policy" />}
      </Page>
    );
  }
  const p = policy.data;
  const users = (agents.data ?? []).filter((a) => a.policy_id === p.id);

  return (
    <Page
      title={p.name}
      description={p.description || undefined}
      crumbs={[{ to: "/policies", label: "Policies" }]}
      meta={<span className="count-line">Used by {plural(users.length, "agent")}</span>}
      actions={
        canEdit ? (
          <>
            <Link className="btn" to={`/policies/${p.id}/edit`}>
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
      <Section title="Scope">
        <DefinitionList
          items={[
            ["Allowed operations", <Chips values={p.allowed_operations} empty="None" tone={operationTone} />],
            ["Allowed resources", <Chips values={p.allowed_resources} empty="None" />],
            ["Denied operations", <Chips values={p.deny_operations} empty="None" tone={() => "red"} />],
            ["Rate limit", p.max_rate > 0 ? `${p.max_rate} calls per minute` : "No limit"],
          ]}
        />
      </Section>

      <Section title="YAML">
        <p className="muted">
          The same scope in the gateway&apos;s policy format. A node&apos;s complete policy file, with every agent
          assigned to it, is on the <Link to="/nodes">Nodes</Link> page.
        </p>
        <ErrorNotice error={yaml.error} onRetry={yaml.reload} />
        {yaml.loading && !yaml.data && <Loading label="Generating YAML" />}
        {yaml.data && <CodeFile file={yaml.data} canDownload />}
      </Section>

      <Section title="Agents using this policy" panel={users.length > 0}>
        {users.length === 0 ? (
          <EmptyState title="Not assigned to any agent" icon={<AgentsIcon />}>
            Assign it from an agent&apos;s page: open the agent, choose Edit, and pick this policy.
          </EmptyState>
        ) : (
          <ul className="link-list">
            {users.map((a) => (
              <li key={a.id}>
                <Avatar name={a.name} id={a.agent_id} size={24} />
                <Link to={`/agents/${a.id}`}>{a.name}</Link> <span className="mono muted small">{a.agent_id}</span>
              </li>
            ))}
          </ul>
        )}
      </Section>

      <FormDialog
        open={deleting}
        title="Delete policy"
        submitLabel="Delete policy"
        danger
        pending={remove.pending}
        error={withConflictHint(
          remove.error,
          "This policy is assigned to one or more agents. Give those agents another policy first, then delete it.",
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
