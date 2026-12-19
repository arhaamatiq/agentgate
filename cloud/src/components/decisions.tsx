import type { ReactNode } from "react";
import type { Decision } from "../api/types";
import { decisionKey } from "../lib/activity";
import { decidedBy, formatDateTime, formatLatency, formatTime, prettyJson } from "../lib/format";
import { ChevronRightIcon, ClockIcon, NodesIcon, ZapIcon } from "./icons";
import { Avatar, CodeFile, DefinitionList, Dialog, FailClosedBadge, TableScroll, Tag, VerdictBadge } from "./ui";

interface TableProps {
  decisions: Decision[];
  caption: string;
  onOpen: (d: Decision) => void;
  showNode?: boolean;
}

function verdictWord(v: string): string {
  return v === "block" ? "blocked" : v === "allow" ? "allowed" : v === "hold" ? "held" : v;
}

export function DecisionTable({ decisions, caption, onOpen, showNode }: TableProps) {
  return (
    <TableScroll label={caption}>
      <table className="table">
        <caption className="sr-only">{caption}</caption>
        <thead>
          <tr>
            <th scope="col">Time</th>
            <th scope="col">Agent</th>
            <th scope="col">Tool</th>
            <th scope="col">Verdict</th>
            <th scope="col">Decided by</th>
            <th scope="col">Policy</th>
            <th scope="col" className="num">
              Latency
            </th>
            {showNode && <th scope="col">Node</th>}
            <th scope="col">
              <span className="sr-only">Details</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {decisions.map((d) => (
            // The row is a larger target for the pointer; keyboard and screen-reader users have the Details button.
            <tr
              key={decisionKey(d)}
              data-verdict={d.verdict}
              className="decision-row"
              onClick={(e) => {
                if ((e.target as HTMLElement).closest("button, a")) return;
                onOpen(d);
              }}
            >
              <td className="ts nowrap">
                <time dateTime={d.ts} title={formatDateTime(d.ts)}>
                  {formatTime(d.ts)}
                </time>
              </td>
              <td className="mono">
                <span className="name-cell">
                  <Avatar name={d.agent_id} id={d.agent_id} size={22} />
                  {d.agent_id}
                </span>
              </td>
              <td className="mono">{d.tool_name}</td>
              <td>
                <span className="badge-row">
                  <VerdictBadge verdict={d.verdict} />
                  {d.fail_closed && <FailClosedBadge />}
                </span>
              </td>
              <td className="nowrap">{decidedBy(d.tier, d.fail_closed)}</td>
              <td className="mono muted">{d.policy}</td>
              <td className="num nowrap mono">{formatLatency(d.latency_us)}</td>
              {showNode && <td className="nowrap">{d.node_name}</td>}
              <td className="row-action">
                <button
                  type="button"
                  className="btn btn-small btn-ghost"
                  onClick={() => onOpen(d)}
                  aria-label={`Details: ${d.tool_name} by ${d.agent_id}, ${verdictWord(d.verdict)} at ${formatTime(d.ts)}`}
                >
                  Details
                  <ChevronRightIcon width={14} height={14} />
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </TableScroll>
  );
}

function yesNo(v: boolean, yes: string, no: string): string {
  return v ? `Yes: ${yes}` : `No: ${no}`;
}

export function DecisionDetail({ decision, onClose }: { decision: Decision | null; onClose: () => void }) {
  const d = decision;
  return (
    <Dialog
      open={d !== null}
      title="Decision details"
      onClose={onClose}
      variant="drawer"
      footer={
        <button type="button" className="btn btn-primary" onClick={onClose}>
          Close
        </button>
      }
    >
      {d && (
        <div className="decision-detail">
          <div className="decision-hero">
            <p className="decision-summary">
              <VerdictBadge verdict={d.verdict} large />
              {d.fail_closed && <FailClosedBadge />}
              <Tag tone={d.tier === 1 ? "indigo" : "violet"}>{decidedBy(d.tier, d.fail_closed)}</Tag>
            </p>
            <p className="decision-call">
              <span className="mono">{d.agent_id}</span> called <span className="mono">{d.tool_name}</span>
            </p>
            <p className="decision-meta">
              <span>
                <ClockIcon /> <time dateTime={d.ts}>{formatDateTime(d.ts)}</time>
              </span>
              <span>
                <ZapIcon /> {formatLatency(d.latency_us)}
              </span>
              <span>
                <NodesIcon /> {d.node_name}
              </span>
            </p>
          </div>

          <h3>Reasoning</h3>
          <p className="reasoning" data-verdict={d.verdict}>
            {d.reasoning || "No reasoning was recorded."}
          </p>

          <h3>How it was decided</h3>
          <DefinitionList
            items={[
              ["Decided by", `${decidedBy(d.tier, d.fail_closed)} (tier ${d.tier})`],
              ["Policy or rule hit", <span className="mono">{d.policy || "—"}</span>],
              ["Severity", d.severity || "—"],
              [
                "Fail-closed",
                yesNo(d.fail_closed, "blocked because a dependency failed", "a normal decision"),
              ],
              ["Cached", yesNo(d.cached, "an earlier judge verdict was reused", "decided fresh")],
              ["Latency", formatLatency(d.latency_us)],
              ...(d.tenure_category
                ? ([
                    ["Tenure category", <span className="mono">{d.tenure_category}</span>],
                    ["Tenure standing", `${d.tenure_tier ?? "—"} (${d.tenure_decision ?? "—"})`],
                    ["Audit sampled", d.audit_selected ? "Yes (random post-graduation audit)" : "No"],
                  ] as [string, ReactNode][])
                : []),
              ...(d.approval_id
                ? ([["Approval ID", <span className="mono">{d.approval_id}</span>]] as [string, ReactNode][])
                : []),
            ]}
          />

          <h3>Arguments</h3>
          {d.arguments === undefined || d.arguments === null ? (
            <p className="muted">This node does not include tool arguments in its feed.</p>
          ) : (
            <CodeFile
              file={{ path: "arguments.json", language: "json", description: "", content: prettyJson(d.arguments) }}
            />
          )}

          <h3>Identifiers</h3>
          <DefinitionList
            items={[
              ["Time", <time dateTime={d.ts}>{formatDateTime(d.ts)}</time>],
              ["Node", d.node_name],
              ["Gateway", <span className="mono">{d.gateway}</span>],
              ["Source", d.source],
              ["Session", <span className="mono wrap-anywhere">{d.session_id}</span>],
              ...(d.user_id ? ([["User", <span className="mono">{d.user_id}</span>]] as [string, ReactNode][]) : []),
              ["Decision ID", <span className="mono wrap-anywhere">{d.event_id}</span>],
              ["Arguments SHA-256", <span className="mono wrap-anywhere">{d.args_sha256}</span>],
            ]}
          />
        </div>
      )}
    </Dialog>
  );
}
