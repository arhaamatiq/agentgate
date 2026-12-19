import { useEffect, useReducer, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { ACTIVITY_STREAM_URL, api } from "../api/client";
import type { Decision, Source } from "../api/types";
import { useApp } from "../app/AppContext";
import { DecisionChart } from "../components/charts";
import { DecisionDetail, DecisionTable } from "../components/decisions";
import { ActivityIcon, BlockIcon, CheckIcon, GaugeIcon, NodesIcon, PauseIcon, PlayIcon, WarnIcon } from "../components/icons";
import { EmptyState, ErrorNotice, Field, Kpi, Loading, Meter, Page, Section, TableScroll } from "../components/ui";
import { useQuery } from "../hooks/useQuery";
import {
  agentStats,
  applyFilters,
  blockRate,
  distinct,
  feedReducer,
  initialFeed,
  isFiltered,
  MAX_ROWS,
  WINDOWS,
  type Filters,
  type WindowId,
} from "../lib/activity";
import { formatLatency, formatPercent, plural } from "../lib/format";
import { compact, summarize } from "../lib/stats";

const PAGE_SIZE = 100;
const ANNOUNCE_EVERY_MS = 5000;
const RETRY_MS = 5000;

type StreamState = "connecting" | "open" | "reconnecting";

function filtersFrom(params: URLSearchParams): Filters {
  const verdict = params.get("verdict");
  const window = params.get("window");
  return {
    node: params.get("node") ?? "",
    agent: params.get("agent") ?? "",
    tool: params.get("tool") ?? "",
    verdict: verdict === "allow" || verdict === "block" || verdict === "hold" ? verdict : "",
    window: WINDOWS.some((w) => w.id === window) ? (window as WindowId) : "all",
  };
}

/** Options for a filter menu: what the data offers, plus the current value if the data no longer has it. */
function withCurrent(values: string[], current: string): string[] {
  return current !== "" && !values.includes(current) ? [current, ...values] : values;
}

const SOURCE_TEXT: Record<Source["state"], string> = {
  connected: "Connected",
  reconnecting: "Reconnecting",
  unavailable: "Unavailable",
};

function SourceList({ sources }: { sources: Source[] }) {
  if (sources.length === 0) return null;
  return (
    <ul className="source-list" aria-label="Decision feed sources">
      {sources.map((s) => (
        <li key={s.node_id}>
          <span className={`badge ${s.state === "connected" ? "badge-allow" : s.state === "unavailable" ? "badge-block" : "badge-warn"}`}>
            {s.state === "connected" ? <CheckIcon /> : s.state === "unavailable" ? <BlockIcon /> : <WarnIcon />}
            {s.node_name}: {SOURCE_TEXT[s.state] ?? s.state}
          </span>
          {s.error && s.state !== "connected" && <span className="small muted">{s.error}</span>}
        </li>
      ))}
    </ul>
  );
}

export function ActivityPage() {
  const { announce } = useApp();
  const [params, setParams] = useSearchParams();
  const filters = filtersFrom(params);
  const [feed, dispatch] = useReducer(feedReducer, initialFeed);
  const [sources, setSources] = useState<Record<string, Source>>({});
  const [stream, setStream] = useState<StreamState>("connecting");
  const [history, setHistory] = useState<{ loaded: boolean; error?: unknown }>({ loaded: false });
  const [open, setOpen] = useState<Decision | null>(null);
  const [visible, setVisible] = useState(PAGE_SIZE);
  // The time-window filter needs "now"; a slow tick keeps it honest without re-rendering per decision.
  const [now, setNow] = useState(() => Date.now());
  const nodes = useQuery("nodes", (s) => api.nodes(s));

  // New decisions are announced in batches, never one announcement per row.
  const unannounced = useRef({ total: 0, blocked: 0 });
  const pausedRef = useRef(false);
  useEffect(() => {
    pausedRef.current = feed.paused;
  }, [feed.paused]);

  useEffect(() => {
    const ctrl = new AbortController();
    let es: EventSource | null = null;
    let retry: number | undefined;

    api.activity({ limit: MAX_ROWS }, ctrl.signal).then(
      (page) => {
        dispatch({ type: "history", decisions: page.decisions });
        // Live source events are fresher than the snapshot taken with the history.
        setSources((prev) => ({ ...Object.fromEntries(page.sources.map((s) => [s.node_id, s])), ...prev }));
        setHistory({ loaded: true });
      },
      (error: unknown) => {
        if (!ctrl.signal.aborted) setHistory({ loaded: true, error });
      },
    );

    const connect = () => {
      es = new EventSource(ACTIVITY_STREAM_URL);
      es.onopen = () => setStream("open");
      es.onerror = () => {
        setStream("reconnecting");
        // The browser retries by itself unless the server refused the stream outright.
        if (es && es.readyState === EventSource.CLOSED) {
          es.close();
          retry = window.setTimeout(connect, RETRY_MS);
        }
      };
      es.addEventListener("decision", (ev) => {
        try {
          const decision = JSON.parse((ev as MessageEvent<string>).data) as Decision;
          dispatch({ type: "decision", decision });
          unannounced.current.total += 1;
          if (decision.verdict === "block") unannounced.current.blocked += 1;
        } catch {
          /* a malformed frame is dropped, the stream goes on */
        }
      });
      es.addEventListener("source", (ev) => {
        try {
          const source = JSON.parse((ev as MessageEvent<string>).data) as Source;
          setSources((prev) => ({ ...prev, [source.node_id]: source }));
        } catch {
          /* ignored, as above */
        }
      });
    };
    connect();

    const announcer = window.setInterval(() => {
      const { total, blocked } = unannounced.current;
      if (total === 0 || pausedRef.current) return;
      unannounced.current = { total: 0, blocked: 0 };
      announce(`${plural(total, "new decision")}, ${blocked} blocked.`);
    }, ANNOUNCE_EVERY_MS);
    const clock = window.setInterval(() => setNow(Date.now()), 10_000);

    return () => {
      ctrl.abort();
      es?.close();
      window.clearTimeout(retry);
      window.clearInterval(announcer);
      window.clearInterval(clock);
    };
  }, [announce]);

  const setFilter = (name: keyof Filters, value: string) => {
    const next = new URLSearchParams(params);
    if (value === "" || (name === "window" && value === "all")) next.delete(name);
    else next.set(name, value);
    setParams(next, { replace: true });
    setVisible(PAGE_SIZE);
  };
  const clearFilters = () => {
    setParams(new URLSearchParams(), { replace: true });
    setVisible(PAGE_SIZE);
  };

  const filtered = applyFilters(feed.rows, filters, now);
  const shown = filtered.slice(0, visible);
  const stats = agentStats(filtered);
  const overall = blockRate(filtered);
  const summary = summarize(filtered);
  const sourceList = Object.values(sources).sort((a, b) => a.node_name.localeCompare(b.node_name));
  const nodeOptions = new Map<string, string>();
  for (const n of nodes.data ?? []) nodeOptions.set(n.id, n.name);
  for (const s of sourceList) nodeOptions.set(s.node_id, s.node_name);
  if (filters.node !== "" && !nodeOptions.has(filters.node)) nodeOptions.set(filters.node, filters.node);
  const multiNode = nodeOptions.size > 1;
  const noFeeds = history.loaded && !history.error && sourceList.length === 0 && feed.rows.length === 0;

  const statusText = feed.paused
    ? `Paused. ${plural(feed.pending.length, "new decision")} waiting.`
    : stream === "open"
      ? "Live. New decisions appear at the top."
      : stream === "connecting"
        ? "Connecting to the decision stream…"
        : "Connection lost. Reconnecting…";

  return (
    <Page
      title="Activity"
      description="Every tool call your gateways decide, as it happens. Each row is one decision: allowed or blocked, by the rules or by the LLM judge."
      actions={
        <button
          type="button"
          className={`btn${feed.paused ? " btn-primary" : ""}`}
          onClick={() => {
            if (feed.paused) {
              unannounced.current = { total: 0, blocked: 0 };
              announce(`Resumed. ${plural(feed.pending.length, "new decision")} added.`);
              dispatch({ type: "resume" });
            } else {
              dispatch({ type: "pause" });
              announce("Paused. New decisions are held until you resume.");
            }
          }}
        >
          {feed.paused ? <PlayIcon /> : <PauseIcon />}
          {feed.paused ? `Resume (${feed.pending.length} new)` : "Pause"}
        </button>
      }
    >
      <div className="live-bar">
        <div className="live-status" data-stream={feed.paused ? "paused" : stream} data-testid="live-status">
          <span className={`live-dot${!feed.paused && stream === "open" ? " is-live" : ""}`} aria-hidden="true" />
          <p>{statusText}</p>
        </div>
        <SourceList sources={sourceList} />
      </div>
      <ErrorNotice error={history.error} />

      {noFeeds ? (
        <EmptyState
          title="No decision feed to show"
          icon={<NodesIcon />}
          action={
            <Link className="btn btn-primary" to="/nodes">
              Go to Nodes
            </Link>
          }
        >
          Register a node and start its gateway with the decision feed on (AGENTGATE_DECISION_FEED=true). Decisions
          then stream here as agents make tool calls.
        </EmptyState>
      ) : (
        <>
          <form className="filters" aria-label="Filter decisions" onSubmit={(e) => e.preventDefault()}>
            {nodeOptions.size > 0 && (
              <Field label="Node">
                {(c) => (
                  <select {...c} value={filters.node} onChange={(e) => setFilter("node", e.target.value)}>
                    <option value="">All nodes</option>
                    {[...nodeOptions.entries()].map(([id, name]) => (
                      <option key={id} value={id}>
                        {name}
                      </option>
                    ))}
                  </select>
                )}
              </Field>
            )}
            <Field label="Agent">
              {(c) => (
                <select {...c} value={filters.agent} onChange={(e) => setFilter("agent", e.target.value)}>
                  <option value="">All agents</option>
                  {withCurrent(distinct(feed.rows, "agent_id"), filters.agent).map((a) => (
                    <option key={a} value={a}>
                      {a}
                    </option>
                  ))}
                </select>
              )}
            </Field>
            <Field label="Tool">
              {(c) => (
                <select {...c} value={filters.tool} onChange={(e) => setFilter("tool", e.target.value)}>
                  <option value="">All tools</option>
                  {withCurrent(distinct(feed.rows, "tool_name"), filters.tool).map((t) => (
                    <option key={t} value={t}>
                      {t}
                    </option>
                  ))}
                </select>
              )}
            </Field>
            <Field label="Verdict">
              {(c) => (
                <select {...c} value={filters.verdict} onChange={(e) => setFilter("verdict", e.target.value)}>
                  <option value="">All verdicts</option>
                  <option value="allow">Allowed</option>
                  <option value="block">Blocked</option>
                  <option value="hold">Held</option>
                </select>
              )}
            </Field>
            <Field label="Time window">
              {(c) => (
                <select {...c} value={filters.window} onChange={(e) => setFilter("window", e.target.value)}>
                  {WINDOWS.map((w) => (
                    <option key={w.id} value={w.id}>
                      {w.label}
                    </option>
                  ))}
                </select>
              )}
            </Field>
            {isFiltered(filters) && (
              <button type="button" className="btn filters-clear" onClick={clearFilters}>
                Clear filters
              </button>
            )}
          </form>

          <section className="section" style={{ marginTop: 0 }} aria-label="The decisions that match the filters, at a glance">
            <div className="kpis">
              <Kpi label="Decisions" icon={<ActivityIcon />} value={compact(summary.total)} sub={isFiltered(filters) ? "Matching the filters" : "Loaded in this view"} />
              <Kpi label="Blocked" icon={<BlockIcon />} value={formatPercent(overall.rate)} sub={plural(summary.blocked, "blocked call")}>
                <Meter value={overall.rate} kind="block" />
              </Kpi>
              <Kpi label="Fail-closed" icon={<WarnIcon />} value={compact(summary.failClosed)} sub="Blocked because a dependency gave no answer" />
              <Kpi
                label="Median latency"
                icon={<GaugeIcon />}
                value={summary.p50 === null ? "—" : formatLatency(summary.p50)}
                sub={summary.p99 === null ? "No decisions yet" : `p99 ${formatLatency(summary.p99)}`}
              />
            </div>
          </section>

          <DecisionChart
            title="Decisions over time"
            decisions={filtered}
            subtitle={isFiltered(filters) ? "The decisions that match the filters." : "Every decision loaded in this view."}
          />

          <Section title="Decisions">
            <p className="count-line" data-testid="decision-count">
              Showing {shown.length} of {plural(filtered.length, "matching decision")}
              {isFiltered(filters) ? ` (${feed.rows.length} loaded)` : ""}. The browser keeps the latest {MAX_ROWS}.
            </p>
            {!history.loaded && feed.rows.length === 0 ? (
              <Loading label="Loading decisions" />
            ) : filtered.length === 0 ? (
              <EmptyState title={feed.rows.length === 0 ? "No decisions yet" : "No decisions match these filters"}>
                {feed.rows.length === 0
                  ? "The stream is open. Decisions appear here the moment an agent makes a tool call."
                  : "Change or clear the filters to see more."}
              </EmptyState>
            ) : (
              <>
                <DecisionTable decisions={shown} caption="Gateway decisions, newest first" onOpen={setOpen} showNode={multiNode} />
                {filtered.length > shown.length && (
                  <p className="more">
                    <button type="button" className="btn" onClick={() => setVisible((v) => v + PAGE_SIZE)}>
                      Show {Math.min(PAGE_SIZE, filtered.length - shown.length)} more
                    </button>
                  </p>
                )}
              </>
            )}
          </Section>

          <Section title="Block rate by agent">
            <p className="muted small">
              Over the {plural(filtered.length, "loaded decision")} that match the filters above, not all time:{" "}
              {overall.blocked} blocked ({formatPercent(overall.rate)}).
            </p>
            {stats.length > 0 && (
              <TableScroll label="Block rate by agent">
                <table className="table table-narrow">
                  <caption className="sr-only">Decisions and block rate per agent, over the loaded window</caption>
                  <thead>
                    <tr>
                      <th scope="col">Agent</th>
                      <th scope="col" className="num">
                        Decisions
                      </th>
                      <th scope="col" className="num">
                        Blocked
                      </th>
                      <th scope="col" className="num">
                        Block rate
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {stats.map((s) => (
                      <tr key={s.agent_id}>
                        <th scope="row" className="mono">
                          {s.agent_id}
                        </th>
                        <td className="num">{s.total}</td>
                        <td className="num">{s.blocked}</td>
                        <td className="num">
                          <span className="meter-cell">
                            <Meter value={s.rate} kind="block" />
                            {formatPercent(s.rate)}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </TableScroll>
            )}
          </Section>
        </>
      )}

      <DecisionDetail decision={open} onClose={() => setOpen(null)} />
    </Page>
  );
}
