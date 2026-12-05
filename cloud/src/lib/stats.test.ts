import { describe, expect, it } from "vitest";
import type { Decision } from "../api/types";
import { bucketize, compact, initials, niceTicks, operationTone, percentile, summarize, toneOf } from "./stats";

function decision(ts: string, verdict: "allow" | "block", extra: Partial<Decision> = {}): Decision {
  return {
    v: 1,
    event_id: `${ts}-${verdict}`,
    ts,
    gateway: "gw",
    source: "check",
    agent_id: "agent",
    session_id: "s",
    tool_name: "execute_sql",
    args_sha256: "",
    verdict,
    tier: 1,
    policy: "",
    severity: "",
    reasoning: "",
    fail_closed: false,
    cached: false,
    latency_us: 100,
    node_id: "n",
    node_name: "node",
    ...extra,
  };
}

describe("percentile", () => {
  it("uses the nearest rank", () => {
    expect(percentile([5, 1, 3, 2, 4], 50)).toBe(3);
    expect(percentile([1, 2, 3, 4], 50)).toBe(2);
    expect(percentile([1, 2, 3, 4, 5, 6, 7, 8, 9, 100], 99)).toBe(100);
  });
  it("is null without values", () => {
    expect(percentile([], 50)).toBeNull();
  });
});

describe("summarize", () => {
  it("counts verdicts, fail-closed blocks and rule decisions", () => {
    const s = summarize([
      decision("2026-12-04T10:00:00Z", "allow", { latency_us: 200 }),
      decision("2026-12-04T10:00:01Z", "block", { tier: 2, fail_closed: true, latency_us: 900 }),
      decision("2026-12-04T10:00:02Z", "block", { latency_us: 400 }),
    ]);
    expect(s).toMatchObject({ total: 3, allowed: 1, blocked: 2, failClosed: 1, byRules: 2, p50: 400, p99: 900 });
  });
});

describe("bucketize", () => {
  it("keeps empty buckets inside the span and counts each verdict", () => {
    const { step, buckets } = bucketize([
      decision("2026-12-04T10:00:00.100Z", "allow"),
      decision("2026-12-04T10:00:00.900Z", "block"),
      decision("2026-12-04T10:00:03.000Z", "allow"),
    ]);
    expect(step).toBe(1000);
    expect(buckets.map((b) => [b.allowed, b.blocked])).toEqual([
      [1, 1],
      [0, 0],
      [0, 0],
      [1, 0],
    ]);
  });

  it("widens the step to stay within the bucket limit", () => {
    const { step, buckets } = bucketize(
      [decision("2026-12-04T10:00:00Z", "allow"), decision("2026-12-04T12:00:00Z", "block")],
      30,
    );
    expect(step).toBe(5 * 60_000);
    expect(buckets.length).toBeLessThanOrEqual(30);
    expect(buckets.reduce((n, b) => n + b.allowed + b.blocked, 0)).toBe(2);
  });

  it("returns no buckets for no decisions", () => {
    expect(bucketize([]).buckets).toEqual([]);
  });
});

describe("niceTicks", () => {
  it("rounds the top of the axis up to a clean step", () => {
    expect(niceTicks(7)).toEqual([0, 2, 4, 6, 8]);
    expect(niceTicks(1)).toEqual([0, 1]);
    expect(niceTicks(180)).toEqual([0, 50, 100, 150, 200]);
  });
});

describe("labels and tones", () => {
  it("compacts only large numbers", () => {
    expect(compact(1284)).toBe("1,284");
    expect(compact(12_900)).toBe("12.9K");
  });
  it("takes initials from names and ids", () => {
    expect(initials("Research Agent")).toBe("RA");
    expect(initials("build-agent")).toBe("BA");
    expect(initials("x")).toBe("X");
  });
  it("gives an id the same tone every time and operations fixed tones", () => {
    expect(toneOf("research-agent")).toBe(toneOf("research-agent"));
    expect(operationTone("destructive")).toBe("red");
    expect(operationTone("something-else")).toBe("neutral");
  });
});
