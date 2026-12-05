import type { ReactNode } from "react";
import type { Decision } from "../api/types";
import { decisionKey } from "../lib/activity";
import { decidedBy, formatDateTime, formatLatency, formatTime, prettyJson } from "../lib/format";
import { WarnIcon } from "./icons";
import { CodeFile, DefinitionList, Dialog, TableScroll, VerdictBadge } from "./ui";

interface TableProps {
  decisions: Decision[];
  caption: string;
  onOpen: (d: Decision) => void;
  showNode?: boolean;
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
            <tr key={decisionKey(d)} data-verdict={d.verdict}>
              <td className="nowrap">
                <time dateTime={d.ts} title={formatDateTime(d.ts)}>
                  {formatTime(d.ts)}
                </time>
              </td>
              <td className="mono">{d.agent_id}</td>
              <td className="mono">{d.tool_name}</td>
              <td>
                <span className="badge-row">
                  <VerdictBadge verdict={d.verdict} />
                  {d.fail_closed && (
                    <span className="badge badge-warn">
                      <WarnIcon /> Fail-closed
                    </span>
                  )}
                </span>
              </td>
              <td>{decidedBy(d.tier, d.fail_closed)}</td>
              <td className="mono">{d.policy}</td>
              <td className="num nowrap">{formatLatency(d.latency_us)}</td>
              {showNode && <td>{d.node_name}</td>}
              <td className="row-action">
                <button
                  type="button"
                  className="btn btn-small"
                  onClick={() => onOpen(d)}
                  aria-label={`Details: ${d.tool_name} by ${d.agent_id}, ${d.verdict === "block" ? "blocked" : d.verdict === "allow" ? "allowed" : d.verdict} at ${formatTime(d.ts)}`}
                >
                  Details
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
          <p className="decision-summary">
            <VerdictBadge verdict={d.verdict} />{" "}
            <span>
              <span className="mono">{d.agent_id}</span> called <span className="mono">{d.tool_name}</span>
            </span>
          </p>

          <h3>Reasoning</h3>
          <p className="reasoning">{d.reasoning || "No reasoning was recorded."}</p>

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
