import type { Decision } from "../api/types";

/** Decisions kept in the browser. Older ones fall off the end. */
export const MAX_ROWS = 1000;

export interface FeedState {
  /** Newest first: what the table shows. */
  rows: Decision[];
  /** Arrived while paused, newest first. Shown on resume. */
  pending: Decision[];
  paused: boolean;
}

export type FeedAction =
  | { type: "history"; decisions: Decision[] }
  | { type: "decision"; decision: Decision }
  | { type: "pause" }
  | { type: "resume" };

export const initialFeed: FeedState = { rows: [], pending: [], paused: false };

/** A decision id is only unique per node, so the key carries both. */
export function decisionKey(d: Pick<Decision, "node_id" | "event_id">): string {
  return `${d.node_id}:${d.event_id}`;
}

function timeOf(d: Decision): number {
  const t = Date.parse(d.ts);
  return Number.isNaN(t) ? 0 : t;
}

// Newest first. Timestamps are compared as instants (the gateway trims
// trailing zeros, so the strings do not sort), and the time-ordered event id
// settles decisions made within the same millisecond.
export function newestFirst(a: Decision, b: Decision): number {
  const dt = timeOf(b) - timeOf(a);
  if (dt !== 0) return dt;
  if (a.event_id === b.event_id) return 0;
  return a.event_id < b.event_id ? 1 : -1;
}

function merge(into: Decision[], incoming: Decision[]): Decision[] {
  if (incoming.length === 0) return into;
  const seen = new Set(into.map(decisionKey));
  const fresh: Decision[] = [];
  for (const d of incoming) {
    const k = decisionKey(d);
    if (!seen.has(k)) {
      seen.add(k);
      fresh.push(d);
    }
  }
  if (fresh.length === 0) return into;
  return [...fresh, ...into].sort(newestFirst).slice(0, MAX_ROWS);
}

export function feedReducer(state: FeedState, action: FeedAction): FeedState {
  switch (action.type) {
    case "history": {
      // History never goes to `pending`: it is what was already there, not news.
      const rows = merge(state.rows, action.decisions);
      if (rows === state.rows) return state;
      const shown = new Set(rows.map(decisionKey));
      const pending = state.pending.filter((d) => !shown.has(decisionKey(d)));
      return { ...state, rows, pending };
    }
    case "decision": {
      if (state.paused) {
        const known = new Set(state.rows.map(decisionKey));
        if (known.has(decisionKey(action.decision))) return state;
        const pending = merge(state.pending, [action.decision]);
        return pending === state.pending ? state : { ...state, pending };
      }
      const rows = merge(state.rows, [action.decision]);
      return rows === state.rows ? state : { ...state, rows };
    }
    case "pause":
      return state.paused ? state : { ...state, paused: true };
    case "resume":
      if (!state.paused) return state;
      return { rows: merge(state.rows, state.pending), pending: [], paused: false };
  }
}

export type WindowId = "all" | "5m" | "15m" | "1h" | "24h";

export const WINDOWS: { id: WindowId; label: string; ms: number | null }[] = [
  { id: "all", label: "All loaded", ms: null },
  { id: "5m", label: "Last 5 minutes", ms: 5 * 60_000 },
  { id: "15m", label: "Last 15 minutes", ms: 15 * 60_000 },
  { id: "1h", label: "Last hour", ms: 60 * 60_000 },
  { id: "24h", label: "Last 24 hours", ms: 24 * 60 * 60_000 },
];

export interface Filters {
  node: string;
  agent: string;
  tool: string;
  verdict: "" | "allow" | "block" | "hold";
  window: WindowId;
}

export const noFilters: Filters = { node: "", agent: "", tool: "", verdict: "", window: "all" };

export function isFiltered(f: Filters): boolean {
  return f.node !== "" || f.agent !== "" || f.tool !== "" || f.verdict !== "" || f.window !== "all";
}

export function applyFilters(rows: Decision[], f: Filters, now: number): Decision[] {
  const span = WINDOWS.find((w) => w.id === f.window)?.ms ?? null;
  const since = span === null ? null : now - span;
  return rows.filter(
    (d) =>
      (f.node === "" || d.node_id === f.node) &&
      (f.agent === "" || d.agent_id === f.agent) &&
      (f.tool === "" || d.tool_name === f.tool) &&
      (f.verdict === "" || d.verdict === f.verdict) &&
      (since === null || timeOf(d) >= since),
  );
}

/** Distinct values of one field, sorted, for the filter menus. */
export function distinct(rows: Decision[], field: "agent_id" | "tool_name"): string[] {
  return [...new Set(rows.map((d) => d[field]))].filter((v) => v !== "").sort((a, b) => a.localeCompare(b));
}

export interface BlockRate {
  total: number;
  blocked: number;
  /** blocked / total, or null when there is nothing to divide by. */
  rate: number | null;
}

export function blockRate(rows: Decision[]): BlockRate {
  const total = rows.length;
  const blocked = rows.reduce((n, d) => n + (d.verdict === "block" ? 1 : 0), 0);
  return { total, blocked, rate: total === 0 ? null : blocked / total };
}

export interface AgentStat extends BlockRate {
  agent_id: string;
}

/** Totals and block rate per agent, busiest first. */
export function agentStats(rows: Decision[]): AgentStat[] {
  const by = new Map<string, { total: number; blocked: number }>();
  for (const d of rows) {
    const s = by.get(d.agent_id) ?? { total: 0, blocked: 0 };
    s.total += 1;
    if (d.verdict === "block") s.blocked += 1;
    by.set(d.agent_id, s);
  }
  return [...by.entries()]
    .map(([agent_id, s]) => ({ agent_id, total: s.total, blocked: s.blocked, rate: s.total ? s.blocked / s.total : null }))
    .sort((a, b) => b.total - a.total || a.agent_id.localeCompare(b.agent_id));
}
