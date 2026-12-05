import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api } from "../api/client";
import { useApp } from "../app/AppContext";
import {
  CodeFile,
  DefinitionList,
  EmptyState,
  ErrorNotice,
  FormDialog,
  Loading,
  Page,
  Section,
} from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useQuery } from "../hooks/useQuery";
import { withConflictHint } from "../lib/errors";

function Chips({ values, empty }: { values: string[]; empty: string }) {
  if (values.length === 0) return <>{empty}</>;
  return (
    <span className="chip-row">
      {values.map((v) => (
        <span className="chip" key={v}>
          {v}
        </span>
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
    announce(`Policy ${policy.data?.name ?? ""} deleted.`);
    navigate("/policies");
  });

  if (!policy.data) {
    return (
      <Page title="Policy" back={{ to: "/policies", label: "Policies" }}>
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
      back={{ to: "/policies", label: "Policies" }}
      actions={
        canEdit ? (
          <>
            <Link className="btn" to={`/policies/${p.id}/edit`}>
              Edit
            </Link>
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
          </>
        ) : undefined
      }
    >
      <Section title="Scope">
        <DefinitionList
          items={[
            ["Allowed operations", <Chips values={p.allowed_operations} empty="None" />],
            ["Allowed resources", <Chips values={p.allowed_resources} empty="None" />],
            ["Denied operations", <Chips values={p.deny_operations} empty="None" />],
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

      <Section title="Agents using this policy">
        {users.length === 0 ? (
          <EmptyState title="Not assigned to any agent">
            Assign it from an agent&apos;s page: open the agent, choose Edit, and pick this policy.
          </EmptyState>
        ) : (
          <ul className="link-list">
            {users.map((a) => (
              <li key={a.id}>
                <Link to={`/agents/${a.id}`}>{a.name}</Link> <span className="mono muted">{a.agent_id}</span>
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
