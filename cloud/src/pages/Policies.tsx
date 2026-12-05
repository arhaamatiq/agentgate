import { Link } from "react-router-dom";
import { api } from "../api/client";
import { useApp } from "../app/AppContext";
import { PlusIcon } from "../components/icons";
import { EmptyState, ErrorNotice, Loading, Page, TableScroll } from "../components/ui";
import { useQuery } from "../hooks/useQuery";
import { plural } from "../lib/format";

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
                <th scope="col">Resources</th>
                <th scope="col">Rate limit</th>
                <th scope="col">Used by</th>
              </tr>
            </thead>
            <tbody>
              {policies.data.map((p) => (
                <tr key={p.id}>
                  <th scope="row">
                    <Link to={`/policies/${p.id}`}>{p.name}</Link>
                  </th>
                  <td>
                    {p.allowed_operations.length > 0 ? (
                      <span className="chip-row">
                        {p.allowed_operations.map((op) => (
                          <span className="chip" key={op}>
                            {op}
                          </span>
                        ))}
                      </span>
                    ) : (
                      "None"
                    )}
                  </td>
                  <td>{plural(p.allowed_resources.length, "resource")}</td>
                  <td>{p.max_rate > 0 ? `${p.max_rate} calls/min` : "No limit"}</td>
                  <td>{plural(p.agent_count, "agent")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableScroll>
      )}
    </Page>
  );
}
