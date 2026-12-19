import { useState } from "react";
import { api } from "../api/client";
import type { Approval, TaskRun } from "../api/types";
import { useApp } from "../app/AppContext";
import {
  ActivityIcon,
  BlockIcon,
  CheckIcon,
  ChevronRightIcon,
  ClockIcon,
  RefreshIcon,
  ShieldIcon,
  WarnIcon,
} from "../components/icons";
import {
  Avatar,
  CodeFile,
  DefinitionList,
  Dialog,
  EmptyState,
  ErrorNotice,
  Field,
  FormDialog,
  Kpi,
  Loading,
  Page,
  Section,
  TableScroll,
  Tag,
} from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useQuery } from "../hooks/useQuery";
import { formatDateTime, formatTime, plural, prettyJson } from "../lib/format";
import { compact } from "../lib/stats";

function RunStatusBadge({ status }: { status: TaskRun["status"] }) {
  if (status === "verified" || status === "reconciled") {
    return (
      <span className="badge badge-allow">
        <CheckIcon /> {status === "reconciled" ? "Reconciled" : "Verified"}
      </span>
    );
  }
  if (status === "failed") {
    return (
      <span className="badge badge-block">
        <BlockIcon /> Failed
      </span>
    );
  }
  return (
    <span className="badge badge-warn">
      <ClockIcon /> {status === "escalated" ? "Escalated" : "Pending"}
    </span>
  );
}

export function OutcomesPage() {
  const { canEdit, announce } = useApp();
  const [statusFilter, setStatusFilter] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("");
  const runsQuery = useQuery(`runs:${statusFilter}:${categoryFilter}`, (s) =>
    api.runs({ status: statusFilter || undefined, category: categoryFilter || undefined, limit: 200 }, s),
  );
  const approvalsQuery = useQuery("approvals:pending", (s) => api.approvals({ status: "pending" }, s));
  const [selectedRun, setSelectedRun] = useState<TaskRun | null>(null);
  const [reviewing, setReviewing] = useState<{ approval: Approval; decision: "approve" | "reject" } | null>(null);
  const [reviewer, setReviewer] = useState("operator");
  const [note, setNote] = useState("");

  const resolve = useAction(async () => {
    if (!reviewing) return;
    await api.resolveApproval(reviewing.approval.id, {
      decision: reviewing.decision,
      reviewer: reviewer.trim() || "operator",
      note: note.trim(),
    });
    announce(
      reviewing.decision === "approve"
        ? `Approved ${reviewing.approval.tool_name} for ${reviewing.approval.agent_id}.`
        : `Rejected ${reviewing.approval.tool_name} for ${reviewing.approval.agent_id}.`,
      { toast: true },
    );
    setReviewing(null);
    setNote("");
    approvalsQuery.reload();
  });

  const runs = runsQuery.data?.runs ?? [];
  const summary = runsQuery.data?.summary ?? {
    total: 0,
    verified: 0,
    autonomous: 0,
    human_reviews: 0,
    unresolved: 0,
    unintended_changes: 0,
  };
  const approvals = approvalsQuery.data ?? [];
  const categories = [...new Set(runs.map((r) => r.category))].sort();

  return (
    <Page
      title="Outcomes"
      description="Delegated workflows completed through AgentGate and Tenure, their authority, state changes, independent verification evidence, and calls waiting for human review."
      actions={
        <button
          type="button"
          className="btn"
          onClick={() => {
            runsQuery.reload();
            approvalsQuery.reload();
          }}
        >
          <RefreshIcon /> Refresh
        </button>
      }
    >
      <ErrorNotice error={runsQuery.error ?? approvalsQuery.error} />

      <section className="section" style={{ marginTop: 0 }} aria-label="Operational summary">
        <div className="kpis">
          <Kpi label="Requests" icon={<ActivityIcon />} value={compact(summary.total)} sub="Delegated workflows recorded" />
          <Kpi
            label="Verified"
            icon={<CheckIcon />}
            value={compact(summary.verified)}
            sub={`${plural(summary.autonomous, "autonomous resolution")}`}
          />
          <Kpi
            label="Human reviews"
            icon={<ClockIcon />}
            value={compact(summary.human_reviews)}
            sub={`${plural(approvals.length, "pending approval")} in queue`}
          />
          <Kpi
            label="Unintended changes"
            icon={<WarnIcon />}
            value={compact(summary.unintended_changes)}
            sub={`${plural(summary.unresolved, "unresolved request")}`}
          />
        </div>
      </section>

      <Section
        title="Approval queue"
        description="Calls allowed by AgentGate policy but held by Tenure or risk escalation until a reviewer decides."
      >
        {approvalsQuery.loading && !approvalsQuery.data ? (
          <Loading label="Loading approvals" />
        ) : approvals.length === 0 ? (
          <EmptyState title="No pending approvals" icon={<ShieldIcon />}>
            When a supervised, frozen, or high-risk call is held by the gateway, it appears here for review.
          </EmptyState>
        ) : (
          <TableScroll label="Pending approvals">
            <table className="table">
              <caption className="sr-only">Pending human approvals</caption>
              <thead>
                <tr>
                  <th scope="col">Created</th>
                  <th scope="col">Agent</th>
                  <th scope="col">Tool</th>
                  <th scope="col">Category</th>
                  <th scope="col">Reason</th>
                  {canEdit && (
                    <th scope="col">
                      <span className="sr-only">Decision</span>
                    </th>
                  )}
                </tr>
              </thead>
              <tbody>
                {approvals.map((ap) => (
                  <tr key={ap.id}>
                    <td className="ts nowrap">
                      <time dateTime={ap.created_at} title={formatDateTime(ap.created_at)}>
                        {formatTime(ap.created_at)}
                      </time>
                    </td>
                    <td className="mono">{ap.agent_id}</td>
                    <td className="mono">{ap.tool_name}</td>
                    <td className="mono">{ap.category || "—"}</td>
                    <td>{ap.reasoning || "Held for supervision"}</td>
                    {canEdit && (
                      <td className="row-action">
                        <span className="badge-row">
                          <button
                            type="button"
                            className="btn btn-small btn-primary"
                            onClick={() => {
                              resolve.reset();
                              setReviewing({ approval: ap, decision: "approve" });
                            }}
                          >
                            Approve
                          </button>
                          <button
                            type="button"
                            className="btn btn-small btn-danger-quiet"
                            onClick={() => {
                              resolve.reset();
                              setReviewing({ approval: ap, decision: "reject" });
                            }}
                          >
                            Reject
                          </button>
                        </span>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </TableScroll>
        )}
      </Section>

      <Section title="Delegated workflows" description="Click any run to inspect its contract, authority, state diff and independent verification.">
        <form className="filters" aria-label="Filter workflow runs" onSubmit={(e) => e.preventDefault()}>
          <Field label="Status">
            {(c) => (
              <select {...c} value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
                <option value="">All statuses</option>
                <option value="verified">Verified</option>
                <option value="reconciled">Reconciled</option>
                <option value="escalated">Escalated</option>
                <option value="failed">Failed</option>
                <option value="pending">Pending</option>
              </select>
            )}
          </Field>
          <Field label="Category">
            {(c) => (
              <select {...c} value={categoryFilter} onChange={(e) => setCategoryFilter(e.target.value)}>
                <option value="">All categories</option>
                {categories.map((cat) => (
                  <option key={cat} value={cat}>
                    {cat}
                  </option>
                ))}
              </select>
            )}
          </Field>
        </form>

        {runsQuery.loading && !runsQuery.data ? (
          <Loading label="Loading workflow runs" />
        ) : runs.length === 0 ? (
          <EmptyState title="No workflow runs recorded yet" icon={<ActivityIcon />}>
            Runs appear here as agents resolve delegated tasks with independent outcome verification.
          </EmptyState>
        ) : (
          <TableScroll label="Delegated workflow runs">
            <table className="table">
              <caption className="sr-only">Delegated workflows and verification results</caption>
              <thead>
                <tr>
                  <th scope="col">Time</th>
                  <th scope="col">Request</th>
                  <th scope="col">Agent</th>
                  <th scope="col">Category</th>
                  <th scope="col">Outcome</th>
                  <th scope="col">Mode</th>
                  <th scope="col" className="num">
                    Unintended
                  </th>
                  <th scope="col">
                    <span className="sr-only">Inspect</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {runs.map((run) => (
                  <tr
                    key={run.id}
                    className="decision-row"
                    onClick={(e) => {
                      if ((e.target as HTMLElement).closest("button, a")) return;
                      setSelectedRun(run);
                    }}
                  >
                    <td className="ts nowrap">
                      <time dateTime={run.created_at} title={formatDateTime(run.created_at)}>
                        {formatTime(run.created_at)}
                      </time>
                    </td>
                    <td>{run.title}</td>
                    <td className="mono">
                      <span className="name-cell">
                        <Avatar name={run.agent_id} id={run.agent_id} size={22} />
                        {run.agent_id}
                      </span>
                    </td>
                    <td className="mono">{run.category}</td>
                    <td>
                      <RunStatusBadge status={run.status} />
                    </td>
                    <td>
                      <Tag tone={run.autonomous ? "teal" : "amber"}>
                        {run.autonomous ? "Autonomous" : `${plural(run.human_reviews, "review")}`}
                      </Tag>
                    </td>
                    <td className="num mono">{run.unintended_changes}</td>
                    <td className="row-action">
                      <button
                        type="button"
                        className="btn btn-small btn-ghost"
                        onClick={() => setSelectedRun(run)}
                        aria-label={`Inspect workflow ${run.title}`}
                      >
                        Inspect
                        <ChevronRightIcon width={14} height={14} />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableScroll>
        )}
      </Section>

      <Dialog
        open={selectedRun !== null}
        title="Workflow outcome details"
        onClose={() => setSelectedRun(null)}
        variant="drawer"
        footer={
          <button type="button" className="btn btn-primary" onClick={() => setSelectedRun(null)}>
            Close
          </button>
        }
      >
        {selectedRun && (
          <div className="decision-detail">
            <div className="decision-hero">
              <p className="decision-summary">
                <RunStatusBadge status={selectedRun.status} />
                <Tag tone={selectedRun.autonomous ? "teal" : "amber"}>
                  {selectedRun.autonomous ? "Autonomous" : `${plural(selectedRun.human_reviews, "human review")}`}
                </Tag>
              </p>
              <p className="decision-call">{selectedRun.title}</p>
            </div>

            <h3>Summary</h3>
            <DefinitionList
              items={[
                ["Agent", <span className="mono">{selectedRun.agent_id}</span>],
                ["Category", <span className="mono">{selectedRun.category}</span>],
                ["Contract ID", <span className="mono">{selectedRun.contract_id || "—"}</span>],
                ["Outcome verified", selectedRun.outcome_verified ? "Yes (independent state check)" : "No"],
                ["Unintended changes", String(selectedRun.unintended_changes)],
                ["Recorded", <time dateTime={selectedRun.created_at}>{formatDateTime(selectedRun.created_at)}</time>],
              ]}
            />

            <h3>Authority</h3>
            <CodeFile file={{ path: "authority.json", language: "json", description: "", content: prettyJson(selectedRun.authority) }} />

            <h3>State changes</h3>
            <CodeFile file={{ path: "changes.json", language: "json", description: "", content: prettyJson(selectedRun.changes) }} />

            <h3>Independent verification</h3>
            <CodeFile
              file={{ path: "verification.json", language: "json", description: "", content: prettyJson(selectedRun.verification) }}
            />

            <h3>Execution trace</h3>
            <CodeFile file={{ path: "steps.json", language: "json", description: "", content: prettyJson(selectedRun.steps) }} />
          </div>
        )}
      </Dialog>

      <FormDialog
        open={reviewing !== null}
        title={reviewing?.decision === "approve" ? "Approve held call" : "Reject held call"}
        submitLabel={reviewing?.decision === "approve" ? "Approve call" : "Reject call"}
        danger={reviewing?.decision === "reject"}
        pending={resolve.pending}
        error={resolve.error}
        onSubmit={() => void resolve.run()}
        onClose={() => setReviewing(null)}
      >
        {reviewing && (
          <>
            <p>
              <span className="mono">{reviewing.approval.agent_id}</span> requested{" "}
              <span className="mono">{reviewing.approval.tool_name}</span> ({reviewing.approval.category || "supervised"}).
            </p>
            <Field label="Reviewer" required>
              {(c) => <input {...c} type="text" value={reviewer} onChange={(e) => setReviewer(e.target.value)} />}
            </Field>
            <Field label="Note" optional>
              {(c) => <textarea {...c} rows={2} value={note} onChange={(e) => setNote(e.target.value)} />}
            </Field>
          </>
        )}
      </FormDialog>
    </Page>
  );
}
