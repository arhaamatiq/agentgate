import { describe, expect, it } from "vitest";
import type { Decision } from "../api/types";
import {
  agentStats,
  applyFilters,
  blockRate,
  decisionKey,
  distinct,
  feedReducer,
  initialFeed,
  MAX_ROWS,
  noFilters,
} from "./activity";

let seq = 0;
function decision(over: Partial<Decision> = {}): Decision {
  seq += 1;
  return {
    v: 1,
    event_id: `0000-${String(seq).padStart(6, "0")}`,
    ts: new Date(Date.UTC(2026, 11, 4, 12, 0, seq)).toISOString(),
    gateway: "gw-1",
    source: "api",
    agent_id: "reporting-agent",
    session_id: "s1",
    tool_name: "execute_sql",
    args_sha256: "abc",
    verdict: "allow",
    tier: 1,
    policy: "sql_analysis",
    severity: "low",
    reasoning: "Read-only SQL",
    fail_closed: false,
    cached: false,
    latency_us: 420,
    node_id: "node-1",
    node_name: "Local gateway",
    ...over,
  };
}

describe("feedReducer", () => {
  it("puts live decisions at the top, newest first", () => {
    const a = decision();
    const b = decision();
    let s = feedReducer(initialFeed, { type: "decision", decision: a });
    s = feedReducer(s, { type: "decision", decision: b });
    expect(s.rows.map((d) => d.event_id)).toEqual([b.event_id, a.event_id]);
  });

  it("ignores a decision it already has", () => {
    const a = decision();
    const once = feedReducer(initialFeed, { type: "decision", decision: a });
    expect(feedReducer(once, { type: "decision", decision: { ...a } })).toBe(once);
    expect(feedReducer(once, { type: "history", decisions: [a] })).toBe(once);
  });

  it("holds decisions while paused and shows them on resume", () => {
    const a = decision();
    const b = decision();
    const c = decision();
    let s = feedReducer(initialFeed, { type: "decision", decision: a });
    s = feedReducer(s, { type: "pause" });
    s = feedReducer(s, { type: "decision", decision: b });
    s = feedReducer(s, { type: "decision", decision: c });
    expect(s.rows).toHaveLength(1);
    expect(s.pending).toHaveLength(2);
    s = feedReducer(s, { type: "resume" });
    expect(s.paused).toBe(false);
    expect(s.pending).toHaveLength(0);
    expect(s.rows.map((d) => d.event_id)).toEqual([c.event_id, b.event_id, a.event_id]);
  });

  it("merges history under live rows and orders by time, not by string", () => {
    // The gateway trims trailing zeros: ".5Z" is later than ".25Z" but sorts before it as text.
    const early = decision({ ts: "2026-12-04T12:00:00.25Z", event_id: "a" });
    const late = decision({ ts: "2026-12-04T12:00:00.5Z", event_id: "b" });
    const s = feedReducer(initialFeed, { type: "history", decisions: [early, late] });
    expect(s.rows.map((d) => d.event_id)).toEqual(["b", "a"]);
  });

  it("keeps the same decision id from two nodes apart", () => {
    const a = decision({ event_id: "same", node_id: "n1" });
    const b = decision({ event_id: "same", node_id: "n2" });
    const s = feedReducer(initialFeed, { type: "history", decisions: [a, b] });
    expect(s.rows).toHaveLength(2);
    expect(decisionKey(a)).not.toBe(decisionKey(b));
  });

  it("never keeps more than MAX_ROWS", () => {
    const many = Array.from({ length: MAX_ROWS + 25 }, () => decision());
    const s = feedReducer(initialFeed, { type: "history", decisions: many });
    expect(s.rows).toHaveLength(MAX_ROWS);
    expect(s.rows[0]?.event_id).toBe(many[many.length - 1]?.event_id);
  });
});

describe("filters and stats", () => {
  const now = Date.UTC(2026, 11, 4, 13, 0, 0);
  const rows = [
    decision({ agent_id: "a", tool_name: "read_file", verdict: "allow", ts: new Date(now - 60_000).toISOString() }),
    decision({ agent_id: "a", tool_name: "delete_file", verdict: "block", ts: new Date(now - 10 * 60_000).toISOString() }),
    decision({ agent_id: "b", tool_name: "read_file", verdict: "block", node_id: "node-2", ts: new Date(now - 2 * 3600_000).toISOString() }),
  ];

  it("filters by agent, tool, verdict, node and time window", () => {
    expect(applyFilters(rows, { ...noFilters, agent: "a" }, now)).toHaveLength(2);
    expect(applyFilters(rows, { ...noFilters, tool: "read_file" }, now)).toHaveLength(2);
    expect(applyFilters(rows, { ...noFilters, verdict: "block" }, now)).toHaveLength(2);
    expect(applyFilters(rows, { ...noFilters, node: "node-2" }, now)).toHaveLength(1);
    expect(applyFilters(rows, { ...noFilters, window: "5m" }, now)).toHaveLength(1);
    expect(applyFilters(rows, { ...noFilters, window: "1h" }, now)).toHaveLength(2);
    expect(applyFilters(rows, { ...noFilters, agent: "a", verdict: "block", window: "15m" }, now)).toHaveLength(1);
    expect(applyFilters(rows, noFilters, now)).toHaveLength(3);
  });

  it("lists distinct values sorted", () => {
    expect(distinct(rows, "agent_id")).toEqual(["a", "b"]);
    expect(distinct(rows, "tool_name")).toEqual(["delete_file", "read_file"]);
  });

  it("computes block rate overall and per agent", () => {
    expect(blockRate(rows)).toEqual({ total: 3, blocked: 2, rate: 2 / 3 });
    expect(blockRate([])).toEqual({ total: 0, blocked: 0, rate: null });
    expect(agentStats(rows)).toEqual([
      { agent_id: "a", total: 2, blocked: 1, rate: 0.5 },
      { agent_id: "b", total: 1, blocked: 1, rate: 1 },
    ]);
  });
});
