import { test, type Page } from "@playwright/test";
import {
  allowedCall,
  blockedCall,
  createAgent,
  createPolicy,
  createProject,
  ensureNode,
  escalatedCall,
  uid,
} from "./helpers";

// Not part of the suite: run on demand to capture every page, light and dark.
//
//   SHOTS_DIR=/tmp/shots npx playwright test screenshots --project=open
const dir = process.env.SHOTS_DIR;

test.skip(!dir, "set SHOTS_DIR to capture screenshots");

interface Shot {
  name: string;
  path: string;
  prepare?: (page: Page) => Promise<void>;
}

test("capture every page", async ({ page, request }) => {
  test.setTimeout(180_000);
  const tag = uid();
  const node = await ensureNode(request);
  const policy = await createPolicy(request, `Read-only reporting ${tag}`);
  const research = await createProject(request, `Research Infrastructure ${tag}`);
  const development = await createProject(request, `Development ${tag}`);
  const agent = await createAgent(request, {
    project_id: research.id,
    name: "Research Agent",
    agent_id: `research-agent-${tag}`,
    node_id: node.id,
    policy_id: policy.id,
  });
  await createAgent(request, { project_id: development.id, name: "Build Agent", agent_id: `build-agent-${tag}`, node_id: node.id });
  for (let i = 0; i < 4; i++) {
    await allowedCall(request, agent.agent_id);
    await allowedCall(request, `build-agent-${tag}`);
    await blockedCall(request, i % 2 ? agent.agent_id : `build-agent-${tag}`);
  }
  await escalatedCall(request, agent.agent_id);

  const shots: Shot[] = [
    { name: "overview", path: "/" },
    { name: "projects", path: "/projects" },
    { name: "project", path: `/projects/${research.id}` },
    { name: "agents", path: "/agents" },
    { name: "agent", path: `/agents/${agent.id}` },
    {
      name: "connect-agent",
      path: "/agents/new",
      prepare: async (p) => {
        await p.locator('input[type="radio"][value="microsoft-agent-framework"]').check();
        await p.locator('input[type="radio"][value="local"]').check();
        await p.getByLabel("Name", { exact: true }).fill("Analysis Agent");
        await p.getByRole("tab").first().waitFor();
      },
    },
    { name: "policies", path: "/policies" },
    { name: "policy", path: `/policies/${policy.id}` },
    { name: "policy-new", path: "/policies/new" },
    { name: "nodes", path: "/nodes" },
    { name: "integrations", path: "/integrations" },
    { name: "activity", path: "/activity" },
    {
      name: "activity-detail",
      path: "/activity",
      prepare: async (p) => {
        await p.getByRole("button", { name: /^Details/ }).first().click();
        await p.getByRole("dialog").waitFor();
      },
    },
  ];

  for (const scheme of ["light", "dark"] as const) {
    await page.emulateMedia({ colorScheme: scheme });
    for (const shot of shots) {
      await page.setViewportSize({ width: 1360, height: 900 });
      await page.goto(shot.path);
      await page.getByRole("heading", { level: 1 }).waitFor();
      // The activity stream never goes idle, so this wait is bounded.
      await page.waitForLoadState("networkidle", { timeout: 2500 }).catch(() => undefined);
      await shot.prepare?.(page);
      await page.evaluate(() => window.scrollTo(0, 0)); // sticky panels are drawn where they sit at the top
      await page.screenshot({ path: `${dir}/${shot.name}-${scheme}.png`, fullPage: true });
    }
    await page.setViewportSize({ width: 360, height: 780 });
    for (const shot of [shots[0], shots[5], shots[11]]) {
      if (!shot) continue;
      await page.goto(shot.path);
      await page.getByRole("heading", { level: 1 }).waitFor();
      await page.waitForTimeout(400);
      await page.screenshot({ path: `${dir}/${shot.name}-${scheme}-mobile.png`, fullPage: true });
    }
  }
});
