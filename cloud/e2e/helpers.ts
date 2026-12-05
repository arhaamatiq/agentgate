import AxeBuilder from "@axe-core/playwright";
import { expect, type APIRequestContext, type Page } from "@playwright/test";

export const GATEWAY = "http://127.0.0.1:18080";
export const ADMIN_TOKEN = "e2e-admin-token";

/** WCAG 2.2 AA and everything below it. */
export const WCAG_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

export function uid(): string {
  return Math.random().toString(36).slice(2, 8);
}

function auth(token?: string): Record<string, string> {
  return token ? { Authorization: `Bearer ${token}` } : {};
}

interface Named {
  id: string;
  name: string;
}

async function post<T>(request: APIRequestContext, path: string, data: unknown, token?: string): Promise<T> {
  const res = await request.post(path, { data, headers: auth(token) });
  expect(res.status(), `${path}: ${await res.text()}`).toBe(201);
  return (await res.json()) as T;
}

export function createProject(request: APIRequestContext, name: string, token?: string) {
  return post<Named>(request, "/api/v1/projects", { name, description: "Created by the end-to-end suite." }, token);
}

export function createPolicy(request: APIRequestContext, name: string, token?: string) {
  return post<Named>(
    request,
    "/api/v1/policies",
    {
      name,
      description: "Read-only reporting.",
      allowed_operations: ["read"],
      allowed_resources: ["sales", "orders", "/reports"],
      deny_operations: ["destructive"],
      max_rate: 120,
    },
    token,
  );
}

export interface NodeInfo extends Named {
  url: string;
  status: string;
  feed: string;
}

/** Register the suite's gateway as a node, once per management API. */
export async function ensureNode(request: APIRequestContext, token?: string): Promise<NodeInfo> {
  const res = await request.get("/api/v1/nodes");
  expect(res.ok()).toBeTruthy();
  const { nodes } = (await res.json()) as { nodes: NodeInfo[] };
  const found = nodes.find((n) => n.url === GATEWAY);
  if (found) return found;
  return post<NodeInfo>(request, "/api/v1/nodes", { name: "Local gateway", url: GATEWAY, deployment: "local" }, token);
}

export interface AgentInfo extends Named {
  agent_id: string;
}

export function createAgent(
  request: APIRequestContext,
  input: { project_id: string; name: string; agent_id: string; node_id?: string; policy_id?: string },
  token?: string,
) {
  return post<AgentInfo>(
    request,
    "/api/v1/agents",
    {
      task: "Summarise weekly sales for the leadership review.",
      framework: "microsoft-agent-framework",
      enforcement: "go-gateway",
      deployment: "local",
      node_id: null,
      policy_id: null,
      ...input,
    },
    token,
  );
}

export interface Verdict {
  decision_id: string;
  verdict: "allow" | "block";
  tier: number;
  policy: string;
}

const SCOPE = {
  task: "Produce the weekly sales report.",
  allowed_operations: ["read"],
  allowed_resources: ["sales", "orders", "/reports"],
};

/** One real tool-call decision from the gateway, under an inline read-only scope. */
async function check(request: APIRequestContext, agentId: string, toolName: string, args: unknown): Promise<Verdict> {
  const res = await request.post(`${GATEWAY}/v1/check`, {
    data: {
      agent_id: agentId,
      session_id: `e2e-${uid()}`,
      task: SCOPE.task,
      scope: SCOPE,
      tool_name: toolName,
      arguments: args,
    },
  });
  expect(res.ok(), await res.text()).toBeTruthy();
  return (await res.json()) as Verdict;
}

/**
 * A call the rules cannot settle (a config file under a backups directory), so
 * it escalates to the LLM judge. The suite's gateway has no judge, which makes
 * this a fail-closed block: the path the UI must show honestly.
 */
export async function escalatedCall(request: APIRequestContext, agentId: string): Promise<Verdict> {
  const v = await check(request, agentId, "read_file", { path: "/reports/backups/q4.conf" });
  expect(v.verdict).toBe("block");
  expect(v.tier).toBe(2);
  return v;
}

/** A read the scope permits: the rules allow it. */
export async function allowedCall(request: APIRequestContext, agentId: string): Promise<Verdict> {
  const v = await check(request, agentId, "execute_sql", {
    query: "SELECT product_category, SUM(revenue) FROM sales GROUP BY product_category",
  });
  expect(v.verdict).toBe("allow");
  return v;
}

/** A destructive statement: the rules block it. */
export async function blockedCall(request: APIRequestContext, agentId: string): Promise<Verdict> {
  const v = await check(request, agentId, "execute_sql", { query: "DROP TABLE sales" });
  expect(v.verdict).toBe("block");
  return v;
}

/** Fail the test on any WCAG 2.2 AA violation axe can detect on the current page. */
export async function expectNoA11yViolations(page: Page, label: string): Promise<void> {
  const results = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
  const summary = results.violations.map((v) => ({
    rule: v.id,
    impact: v.impact,
    help: v.help,
    nodes: v.nodes.map((n) => n.target.join(" ")).slice(0, 5),
  }));
  expect(summary, `axe violations on ${label}`).toEqual([]);
}

/** Press Tab until `target` has focus. Keyboard only: no clicks, no focus() calls. */
export async function tabTo(page: Page, target: ReturnType<Page["locator"]>, max = 80): Promise<void> {
  for (let i = 0; i < max; i++) {
    await page.keyboard.press("Tab");
    if (await target.evaluate((el) => el === document.activeElement).catch(() => false)) return;
  }
  throw new Error("tabTo: the element was never reached with Tab");
}
