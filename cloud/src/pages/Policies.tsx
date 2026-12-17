import { Link } from "react-router-dom";
import { api } from "../api/client";
import { useApp } from "../app/AppContext";
import { PlusIcon, PoliciesIcon } from "../components/icons";
import { EmptyState, ErrorNotice, Loading, Page, TableScroll, Tag } from "../components/ui";
import { useQuery } from "../hooks/useQuery";
import { plural } from "../lib/format";
import { operationTone } from "../lib/stats";

export function PoliciesPage() {
  const { canEdit } = useApp();
  const policies = useQuery("policies", (s) => api.policies(s));

  return (
    <Page
      title="Policies"
      description="A policy says what an agent may do: which operations, on which resources. Write it once and assign it to any number of agents."
      actions={
        canEdit ? (
          <Link className="btn btn-primary" to="/policies/new">
            <PlusIcon /> New policy
          </Link>
        ) : undefined
      }
    >
      <ErrorNotice error={policies.error} onRetry={policies.reload} />
      {!policies.data ? (
        policies.loading && <Loading label="Loading policies" />
      ) : policies.data.length === 0 ? (
        <EmptyState
          title="No policies yet"
          icon={<PoliciesIcon />}
          action={
            canEdit ? (
              <Link className="btn btn-primary" to="/policies/new">
                New policy
              </Link>
            ) : undefined
          }
        >
          Without a policy an agent has no declared scope. Write one, then assign it when you connect an agent.
        </EmptyState>
      ) : (
        <TableScroll label="Policies">
          <table className="table">
            <caption className="sr-only">Policies in this workspace</caption>
            <thead>
              <tr>
                <th scope="col">Name</th>
                <th scope="col">Allowed operations</th>
                <th scope="col">Denied</th>
                <th scope="col" className="num">
                  Resources
                </th>
                <th scope="col">Rate limit</th>
                <th scope="col">Used by</th>
              </tr>
            </thead>
            <tbody>
              {policies.data.map((p) => (
                <tr key={p.id}>
                  <th scope="row" className="cell-main">
                    <Link to={`/policies/${p.id}`}>{p.name}</Link>
                    {p.description && <span className="cell-sub">{p.description}</span>}
                  </th>
                  <td>
                    {p.allowed_operations.length > 0 ? (
                      <span className="chip-row">
                        {p.allowed_operations.map((op) => (
                          <Tag key={op} mono dot tone={operationTone(op)}>
                            {op}
                          </Tag>
                        ))}
                      </span>
                    ) : (
                      <span className="muted">None</span>
                    )}
                  </td>
                  <td>
                    {p.deny_operations.length > 0 ? (
                      <span className="chip-row">
                        {p.deny_operations.map((op) => (
                          <Tag key={op} mono tone="red">
                            {op}
                          </Tag>
                        ))}
                      </span>
                    ) : (
                      <span className="muted">None</span>
                    )}
                  </td>
                  <td className="num">{p.allowed_resources.length}</td>
                  <td className="nowrap">{p.max_rate > 0 ? `${p.max_rate} calls/min` : <span className="muted">No limit</span>}</td>
                  <td className="nowrap">{plural(p.agent_count, "agent")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableScroll>
      )}
    </Page>
  );
}
