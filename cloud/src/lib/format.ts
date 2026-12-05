const timeFmt = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const dateTimeFmt = new Intl.DateTimeFormat(undefined, {
  year: "numeric",
  month: "short",
  day: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
});

const shortDateTimeFmt = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });

function parse(ts: string | null | undefined): Date | null {
  if (!ts) return null;
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? null : d;
}

export function formatTime(ts: string | null | undefined): string {
  const d = parse(ts);
  return d ? timeFmt.format(d) : "—";
}

/** The time alone for today, the date and time otherwise. */
export function formatWhen(ts: string | null | undefined, now = new Date()): string {
  const d = parse(ts);
  if (!d) return "—";
  return d.toDateString() === now.toDateString() ? timeFmt.format(d) : shortDateTimeFmt.format(d);
}

export function formatDateTime(ts: string | null | undefined): string {
  const d = parse(ts);
  return d ? dateTimeFmt.format(d) : "—";
}

/** Gateway latencies are microseconds; rule decisions are well under a millisecond. */
export function formatLatency(us: number): string {
  if (!Number.isFinite(us) || us < 0) return "—";
  if (us < 1000) return `${(us / 1000).toFixed(2)} ms`;
  if (us < 100_000) return `${(us / 1000).toFixed(1)} ms`;
  if (us < 1_000_000) return `${Math.round(us / 1000)} ms`;
  return `${(us / 1_000_000).toFixed(2)} s`;
}

export function formatPercent(rate: number | null): string {
  if (rate === null) return "—";
  const pct = rate * 100;
  return `${pct >= 10 || pct === 0 ? Math.round(pct) : pct.toFixed(1)}%`;
}

/**
 * Who made the decision. A call the rules could not settle goes to the LLM
 * judge (tier 2); if the judge then gave no usable answer the gateway blocked
 * the call itself, which is not the judge deciding.
 */
export function decidedBy(tier: number, failClosed: boolean): string {
  if (tier === 1) return "Rules";
  if (tier === 2) return failClosed ? "LLM judge (no answer)" : "LLM judge";
  return `Tier ${tier}`;
}

/** Text from the API, split so that `backticked` runs can be shown as code. */
export function inlineCode(text: string): { text: string; code: boolean }[] {
  const parts = text.split("`");
  // An unpaired backtick is just a character: the tail after it stays text.
  const paired = parts.length % 2 === 1 ? parts.length : parts.length - 1;
  return parts
    .map((part, i) => ({ text: i >= paired ? "`" + part : part, code: i % 2 === 1 && i < paired }))
    .filter((part) => part.text !== "");
}

export function plural(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`;
}

/** Suggest a gateway agent id from a display name: ^[a-z0-9][a-z0-9_-]{0,62}$. */
export function slugify(name: string): string {
  return name
    .toLowerCase()
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^[-_]+/, "")
    .replace(/-+$/, "")
    .slice(0, 63);
}

export const AGENT_ID_PATTERN = /^[a-z0-9][a-z0-9_-]{0,62}$/;

/** Split a free-form list typed one per line (commas also accepted for short lists). */
export function splitList(text: string, alsoCommas = false): string[] {
  const parts = text.split(alsoCommas ? /[\n,]/ : /\n/);
  return [...new Set(parts.map((p) => p.trim()).filter((p) => p !== ""))];
}

export function prettyJson(value: unknown): string {
  if (value === undefined) return "";
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}
