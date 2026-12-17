import { useEffect, useId, useMemo, useRef, useState, type ReactNode, type RefObject } from "react";
import type { Decision } from "../api/types";
import { formatDateTime } from "../lib/format";
import { bucketize, niceTicks, stepLabel, type Bucket } from "../lib/stats";
import { BlockIcon, ChartIcon, CheckIcon, TableIcon } from "./icons";
import { TableScroll } from "./ui";

// Allowed and blocked, stacked per time bucket. The two colours were checked
// with the data-viz palette validator in both themes: they stay apart under
// the common colour-vision deficiencies (deutan ΔE 17.8 dark, 16.8 light). The
// dark blocked step is under 3:1 on the surface, so the chart always offers
// its numbers as a table, and the legend and tooltip name both series.

const HEIGHT = 196;
const M = { top: 10, right: 6, bottom: 24, left: 34 };
const MAX_BAR = 24;
const GAP = 2;
const RADIUS = 4;

function useWidth<T extends HTMLElement>(): [RefObject<T | null>, number] {
  const ref = useRef<T>(null);
  const [width, setWidth] = useState(0);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    setWidth(el.clientWidth);
    const ro = new ResizeObserver(([entry]) => {
      if (entry) setWidth(Math.round(entry.contentRect.width));
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return [ref, width];
}

/** A column with a 4px rounded top and a square foot on the baseline. */
function topRounded(x: number, y: number, w: number, h: number, r = RADIUS): string {
  const rr = Math.min(r, w / 2, h);
  return `M${x},${y + h}V${y + rr}Q${x},${y} ${x + rr},${y}H${x + w - rr}Q${x + w},${y} ${x + w},${y + rr}V${y + h}Z`;
}

const clock = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit" });
const clockSeconds = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const day = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric" });

function tickLabel(t: number, step: number): string {
  if (step < 60_000) return clockSeconds.format(t);
  if (step < 24 * 3_600_000) return clock.format(t);
  return day.format(t);
}

function describe(buckets: Bucket[], step: number): string {
  const total = buckets.reduce((n, b) => n + b.allowed + b.blocked, 0);
  const blocked = buckets.reduce((n, b) => n + b.blocked, 0);
  const busiest = buckets.reduce((m, b) => (b.allowed + b.blocked > m.allowed + m.blocked ? b : m), buckets[0] as Bucket);
  const first = buckets[0];
  const last = buckets[buckets.length - 1];
  if (!first || !last) return "No decisions.";
  return (
    `Stacked columns of allowed and blocked decisions per ${stepLabel(step)} interval, ` +
    `${formatDateTime(new Date(first.start).toISOString())} to ${formatDateTime(new Date(last.end).toISOString())}: ` +
    `${total} decisions, ${blocked} blocked. Busiest interval: ${formatDateTime(new Date(busiest.start).toISOString())}, ` +
    `${busiest.allowed + busiest.blocked} decisions. Choose Table for every value.`
  );
}

function Plot({ buckets, step, label }: { buckets: Bucket[]; step: number; label: string }) {
  const [ref, width] = useWidth<HTMLDivElement>();
  const [hover, setHover] = useState<number | null>(null);
  const max = Math.max(1, ...buckets.map((b) => b.allowed + b.blocked));
  const ticks = niceTicks(max, 4);
  const top = ticks[ticks.length - 1] ?? max;
  const plotW = Math.max(0, width - M.left - M.right);
  const plotH = HEIGHT - M.top - M.bottom;
  const band = buckets.length > 0 ? plotW / buckets.length : 0;
  const barW = Math.max(2, Math.min(MAX_BAR, band * 0.64));
  const y = (v: number) => M.top + plotH - (v / top) * plotH;
  const labelEvery = Math.max(1, Math.ceil(buckets.length / Math.max(1, Math.floor(plotW / 84))));
  const hovered = hover === null ? undefined : buckets[hover];

  return (
    <div className="chart" ref={ref}>
      {width > 0 && (
        <svg width={width} height={HEIGHT} role="img" aria-label={label}>
          {ticks.map((t) => (
            <g key={t}>
              <line
                x1={M.left}
                x2={width - M.right}
                y1={y(t)}
                y2={y(t)}
                stroke={t === 0 ? "var(--chart-axis)" : "var(--chart-grid)"}
                strokeWidth={1}
                shapeRendering="crispEdges"
              />
              <text x={M.left - 8} y={y(t)} dy="0.32em" textAnchor="end" className="chart-axis-label">
                {t}
              </text>
            </g>
          ))}
          {buckets.map((b, i) => {
            const x = M.left + i * band + (band - barW) / 2;
            const base = y(0);
            const aH = (b.allowed / top) * plotH;
            const bH = (b.blocked / top) * plotH;
            const dim = hover !== null && hover !== i ? 0.45 : 1;
            return (
              <g key={b.start} opacity={dim}>
                {b.allowed > 0 &&
                  (b.blocked > 0 ? (
                    <rect x={x} y={base - aH} width={barW} height={aH} fill="var(--chart-allow)" />
                  ) : (
                    <path d={topRounded(x, base - aH, barW, aH)} fill="var(--chart-allow)" />
                  ))}
                {b.blocked > 0 && (
                  <path
                    d={topRounded(x, base - aH - bH - (b.allowed > 0 ? GAP : 0), barW, Math.max(1, bH))}
                    fill="var(--chart-block)"
                  />
                )}
              </g>
            );
          })}
          {buckets.map((b, i) =>
            i % labelEvery === 0 ? (
              <text
                key={`x-${b.start}`}
                x={M.left + i * band + band / 2}
                y={HEIGHT - 6}
                textAnchor="middle"
                className="chart-axis-label"
              >
                {tickLabel(b.start, step)}
              </text>
            ) : null,
          )}
          {/* Hit areas: the whole column band, taller and wider than the bar itself. */}
          {buckets.map((b, i) => (
            <rect
              key={`hit-${b.start}`}
              x={M.left + i * band}
              y={M.top}
              width={band}
              height={plotH}
              fill="transparent"
              onPointerEnter={() => setHover(i)}
              onPointerMove={() => setHover(i)}
              onPointerLeave={() => setHover((h) => (h === i ? null : h))}
            />
          ))}
        </svg>
      )}
      {hovered && hover !== null && (
        <div
          className="chart-tip"
          style={{
            left: Math.min(Math.max(M.left + hover * band + band / 2, 80), width - 80),
            top: y(hovered.allowed + hovered.blocked) + 4,
          }}
          aria-hidden="true"
        >
          <p className="chart-tip-time">
            {tickLabel(hovered.start, step)} – {tickLabel(hovered.end, step)}
          </p>
          <p className="chart-tip-row">
            <span className="chart-key" style={{ background: "var(--chart-allow)" }} />
            <strong>{hovered.allowed}</strong>
            <span>allowed</span>
          </p>
          <p className="chart-tip-row">
            <span className="chart-key" style={{ background: "var(--chart-block)" }} />
            <strong>{hovered.blocked}</strong>
            <span>blocked</span>
          </p>
        </div>
      )}
    </div>
  );
}

function DataTable({ buckets, step, title }: { buckets: Bucket[]; step: number; title: string }) {
  return (
    <TableScroll label={`${title}, as a table`}>
      <table className="table table-narrow">
        <caption className="sr-only">
          {title}, per {stepLabel(step)} interval
        </caption>
        <thead>
          <tr>
            <th scope="col">Interval from</th>
            <th scope="col" className="num">
              Allowed
            </th>
            <th scope="col" className="num">
              Blocked
            </th>
          </tr>
        </thead>
        <tbody>
          {buckets.map((b) => (
            <tr key={b.start}>
              <th scope="row" className="mono">
                {formatDateTime(new Date(b.start).toISOString())}
              </th>
              <td className="num">{b.allowed}</td>
              <td className="num">{b.blocked}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </TableScroll>
  );
}

interface ChartProps {
  title: string;
  subtitle?: ReactNode;
  decisions: Decision[];
}

/** Decisions over time as a chart card, with the same numbers one click away as a table. */
export function DecisionChart({ title, subtitle, decisions }: ChartProps) {
  const id = useId();
  const [view, setView] = useState<"chart" | "table">("chart");
  const { step, buckets } = useMemo(() => bucketize(decisions), [decisions]);
  const label = useMemo(() => describe(buckets, step), [buckets, step]);
  return (
    <section className="section panel" aria-labelledby={id}>
      <div className="panel-body">
        <div className="chart-head">
          <div className="chart-titles">
            <h2 id={id}>{title}</h2>
            {subtitle && <p>{subtitle}</p>}
          </div>
          <div className="chart-tools">
            <ul className="legend" aria-label="Legend">
              <li>
                <span className="legend-swatch" style={{ background: "var(--chart-allow)" }} aria-hidden="true" />
                <CheckIcon width={13} height={13} /> Allowed
              </li>
              <li>
                <span className="legend-swatch" style={{ background: "var(--chart-block)" }} aria-hidden="true" />
                <BlockIcon width={13} height={13} /> Blocked
              </li>
            </ul>
            <div className="segmented" role="group" aria-label={`Show ${title.toLowerCase()} as`}>
              <button type="button" aria-pressed={view === "chart"} onClick={() => setView("chart")}>
                <ChartIcon /> Chart
              </button>
              <button type="button" aria-pressed={view === "table"} onClick={() => setView("table")}>
                <TableIcon /> Table
              </button>
            </div>
          </div>
        </div>
        {buckets.length === 0 ? (
          <p className="chart-empty">No decisions to chart yet.</p>
        ) : view === "chart" ? (
          <Plot buckets={buckets} step={step} label={label} />
        ) : (
          <div className="chart">
            <DataTable buckets={buckets} step={step} title={title} />
          </div>
        )}
      </div>
    </section>
  );
}
