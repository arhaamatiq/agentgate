import { describe, expect, it } from "vitest";
import type { Registry } from "../api/types";
import { decidedBy, formatLatency, formatPercent, inlineCode, slugify, splitList } from "./format";
import { needsNode, reconcile, runsWithoutNode, unavailableReason } from "./registry";

// A registry shaped like the server's, with made-up ids: the rules must come
// from the data, not from any name the app knows about.
const registry: Registry = {
  kinds: [
    { id: "framework", name: "Framework", description: "" },
    { id: "enforcement", name: "Enforcement engine", description: "" },
    { id: "deployment", name: "Deployment target", description: "" },
  ],
  integrations: [
    { id: "fw-gateway-only", kind: "framework", name: "Gateway-only framework", summary: "", status: "available", requires: { enforcement: ["gw"] } },
    { id: "fw-both", kind: "framework", name: "Flexible framework", summary: "", status: "available", requires: { enforcement: ["gw", "sdk"] } },
    { id: "gw", kind: "enforcement", name: "Gateway", summary: "", status: "available", capabilities: { needs_node: true, live_activity: true } },
    { id: "sdk", kind: "enforcement", name: "In-process SDK", summary: "", status: "available", capabilities: { needs_node: false, live_activity: false } },
    { id: "cloud-a", kind: "deployment", name: "Cloud A", summary: "", status: "available" },
    { id: "cloud-b", kind: "deployment", name: "Cloud B", summary: "", status: "planned" },
  ],
};
const byId = (id: string) => registry.integrations.find((i) => i.id === id)!;

describe("registry rules", () => {
  it("disables what the selected framework does not support, and says why", () => {
    const selection = { framework: "fw-gateway-only", enforcement: null, deployment: null };
    expect(unavailableReason(registry, selection, byId("sdk"))).toBe("Not supported by Gateway-only framework.");
    expect(unavailableReason(registry, selection, byId("gw"))).toBeNull();
  });

  it("marks planned integrations as unavailable", () => {
    expect(unavailableReason(registry, {}, byId("cloud-b"))).toBe("Planned: not available yet.");
  });

  it("drops an incompatible choice and takes the only one left", () => {
    const next = reconcile(registry, { framework: "fw-gateway-only", enforcement: "sdk", deployment: null }, "framework");
    expect(next.enforcement).toBe("gw");
    const kept = reconcile(registry, { framework: "fw-both", enforcement: "sdk", deployment: null }, "framework");
    expect(kept.enforcement).toBe("sdk");
    const open = reconcile(registry, { framework: "fw-both", enforcement: null, deployment: null }, "framework");
    expect(open.enforcement).toBeNull();
  });

  it("knows when a node is needed", () => {
    expect(needsNode(registry, { enforcement: "gw" })).toBe(true);
    expect(needsNode(registry, { enforcement: "sdk" })).toBe(false);
    expect(runsWithoutNode(registry, { enforcement: "sdk" })?.id).toBe("sdk");
    expect(runsWithoutNode(registry, { enforcement: "gw" })).toBeUndefined();
  });
});

describe("format", () => {
  it("formats gateway latencies from microseconds", () => {
    expect(formatLatency(580)).toBe("0.58 ms");
    expect(formatLatency(7930)).toBe("7.9 ms");
    expect(formatLatency(307_570)).toBe("308 ms");
    expect(formatLatency(2_400_000)).toBe("2.40 s");
  });

  it("formats rates", () => {
    expect(formatPercent(null)).toBe("—");
    expect(formatPercent(0)).toBe("0%");
    expect(formatPercent(0.034)).toBe("3.4%");
    expect(formatPercent(0.5)).toBe("50%");
  });

  it("suggests a valid agent id from a name", () => {
    expect(slugify("Research Agent")).toBe("research-agent");
    expect(slugify("  Ünïcode & Symbols!! ")).toBe("unicode-symbols");
    expect(slugify("---x")).toBe("x");
  });

  it("splits free-form lists", () => {
    expect(splitList("sales\n orders \n\nsales")).toEqual(["sales", "orders"]);
    expect(splitList("delete, restart_service", true)).toEqual(["delete", "restart_service"]);
  });
});

describe("decidedBy", () => {
  it("does not credit the judge with a call it never answered", () => {
    expect(decidedBy(1, false)).toBe("Rules");
    expect(decidedBy(2, false)).toBe("LLM judge");
    expect(decidedBy(2, true)).toBe("LLM judge (no answer)");
    // A rule-tier failure (state or audit down) is still the gateway's own block.
    expect(decidedBy(1, true)).toBe("Rules");
  });
});

describe("inlineCode", () => {
  it("marks backticked runs as code", () => {
    expect(inlineCode("Run `docker compose up`, then open it.")).toEqual([
      { text: "Run ", code: false },
      { text: "docker compose up", code: true },
      { text: ", then open it.", code: false },
    ]);
  });

  it("leaves plain text and an unpaired backtick alone", () => {
    expect(inlineCode("No code here.")).toEqual([{ text: "No code here.", code: false }]);
    expect(inlineCode("a `b` and a stray ` mark")).toEqual([
      { text: "a ", code: false },
      { text: "b", code: true },
      { text: " and a stray ", code: false },
      { text: "` mark", code: false },
    ]);
  });
});
