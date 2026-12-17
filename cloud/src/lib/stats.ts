import type { Decision } from "../api/types";

/** Nearest-rank percentile of `values` (0 < p <= 100), or null for no values. */
export function percentile(values: number[], p: number): number | null {
  const v = values.filter((x) => Number.isFinite(x)).sort((a, b) => a - b);
  if (v.length === 0) return null;
  const rank = Math.ceil((p / 100) * v.length);
  return v[Math.min(v.length, Math.max(1, rank)) - 1] ?? null;
}

export interface Summary {
  total: number;
  allowed: number;
  blocked: number;
  failClosed: number;
  /** Decided by the rules (tier 1), not the judge. */
  byRules: number;
  /** Microseconds; null without decisions. */
  p50: number | null;
  p99: number | null;
}

export function summarize(rows: Decision[]): Summary {
  let allowed = 0;
  let blocked = 0;
  let failClosed = 0;
  let byRules = 0;
  for (const d of rows) {
    if (d.verdict === "allow") allowed += 1;
    else if (d.verdict === "block") blocked += 1;
    if (d.fail_closed) failClosed += 1;
    if (d.tier === 1) byRules += 1;
  }
  const lat = rows.map((d) => d.latency_us);
  return { total: rows.length, allowed, blocked, failClosed, byRules, p50: percentile(lat, 50), p99: percentile(lat, 99) };
}

export interface Bucket {
  /** Epoch milliseconds, inclusive. */
  start: number;
  /** Epoch milliseconds, exclusive. */
  end: number;
  allowed: number;
  blocked: number;
}

const SECOND = 1000;
const MINUTE = 60 * SECOND;
const HOUR = 60 * MINUTE;
/** Bucket widths a chart may use: round numbers a reader can say out loud. */
export const STEPS = [
  SECOND,
  2 * SECOND,
  5 * SECOND,
  10 * SECOND,
  15 * SECOND,
  30 * SECOND,
  MINUTE,
  2 * MINUTE,
  5 * MINUTE,
  10 * MINUTE,
  15 * MINUTE,
  30 * MINUTE,
  HOUR,
  2 * HOUR,
  3 * HOUR,
  6 * HOUR,
  12 * HOUR,
  24 * HOUR,
];

function timeOf(d: Decision): number | null {
  const t = Date.parse(d.ts);
  return Number.isNaN(t) ? null : t;
}

/**
 * Decisions counted per time bucket, oldest bucket first. The bucket width is
 * the smallest round step that covers the decisions' time span in at most
 * `max` buckets; empty buckets inside the span are kept so gaps show as gaps.
 */
export function bucketize(rows: Decision[], max = 36): { step: number; buckets: Bucket[] } {
  const times: number[] = [];
  for (const d of rows) {
    const t = timeOf(d);
    if (t !== null) times.push(t);
  }
  if (times.length === 0) return { step: MINUTE, buckets: [] };
  const lo = Math.min(...times);
  const hi = Math.max(...times);
  const step = STEPS.find((s) => Math.floor(hi / s) - Math.floor(lo / s) + 1 <= max) ?? (STEPS[STEPS.length - 1] as number);
  const first = Math.floor(lo / step) * step;
  const count = Math.floor(hi / step) - Math.floor(lo / step) + 1;
  const buckets: Bucket[] = Array.from({ length: count }, (_, i) => ({
    start: first + i * step,
    end: first + (i + 1) * step,
    allowed: 0,
    blocked: 0,
  }));
  for (const d of rows) {
    const t = timeOf(d);
    if (t === null) continue;
    const b = buckets[Math.floor((t - first) / step)];
    if (!b) continue;
    if (d.verdict === "block") b.blocked += 1;
    else b.allowed += 1;
  }
  return { step, buckets };
}

/** A round axis maximum at or above `n`, and the tick values from 0 to it. */
export function niceTicks(n: number, count = 4): number[] {
  if (n <= 0) return [0, 1];
  const raw = n / count;
  const mag = 10 ** Math.floor(Math.log10(raw));
  const unit = [1, 2, 5, 10].map((m) => m * mag).find((u) => u >= raw) ?? 10 * mag;
  const step = Math.max(1, Math.round(unit));
  const top = Math.ceil(n / step) * step;
  const ticks: number[] = [];
  for (let v = 0; v <= top; v += step) ticks.push(v);
  return ticks;
}

/** 1,284 · 12.9K · 4.2M */
export function compact(n: number): string {
  if (Math.abs(n) < 10_000) return n.toLocaleString("en-US");
  return new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 }).format(n);
}

export function stepLabel(step: number): string {
  if (step < MINUTE) return `${step / SECOND}-second`;
  if (step < HOUR) return `${step / MINUTE}-minute`;
  if (step < 24 * HOUR) return `${step / HOUR}-hour`;
  return "1-day";
}

// ---- identity colours -------------------------------------------------------

/** Eight tones for things that only need telling apart (avatars). Text always says the name. */
export const TONES = ["violet", "blue", "teal", "green", "amber", "orange", "pink", "slate"] as const;
export type Tone = (typeof TONES)[number] | "red" | "cyan" | "indigo" | "neutral";

/** A stable tone for an id: the same agent gets the same colour everywhere. */
export function toneOf(id: string): Tone {
  let h = 2166136261;
  for (let i = 0; i < id.length; i++) {
    h ^= id.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return TONES[(h >>> 0) % TONES.length] as Tone;
}

/** The policy engine's operation classes, each with a fixed colour, so `read` looks the same on every page. */
const OPERATION_TONES: Record<string, Tone> = {
  read: "blue",
  write: "amber",
  send: "violet",
  export: "orange",
  deploy: "indigo",
  config: "teal",
  execute: "pink",
  destructive: "red",
  http: "cyan",
};

export function operationTone(op: string): Tone {
  return OPERATION_TONES[op] ?? "neutral";
}

/** Up to two letters for an avatar: "Research Agent" -> "RA", "build-agent" -> "BA". */
export function initials(name: string): string {
  const words = name
    .replace(/[^\p{L}\p{N}]+/gu, " ")
    .trim()
    .split(" ")
    .filter(Boolean);
  if (words.length === 0) return "?";
  const first = words[0]?.[0] ?? "";
  const second = words.length > 1 ? (words[1]?.[0] ?? "") : (words[0]?.[1] ?? "");
  return (first + second).toUpperCase();
}
