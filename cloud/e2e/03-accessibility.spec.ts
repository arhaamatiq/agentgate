import { expect, test, type Page } from "@playwright/test";
import {
  allowedCall,
  blockedCall,
  createAgent,
  createPolicy,
  createProject,
  ensureNode,
  escalatedCall,
  expectNoA11yViolations,
  uid,
} from "./helpers";

// WCAG 2.2 AA, checked by axe on every view, with dialogs and the decision
// detail open, in light and dark, plus the things axe cannot see: one h1,
// a title per route, focus on navigation, reflow at 320 CSS px.

const tag = uid();
const seeded = { project: "", agent: "", policy: "", agentId: `a11y-agent-${tag}` };

test.beforeAll(async ({ request }) => {
  const node = await ensureNode(request);
  const policy = await createPolicy(request, `Accessibility policy ${tag}`);
  const project = await createProject(request, `Accessibility project ${tag}`);
  const agent = await createAgent(request, {
    project_id: project.id,
    name: `Accessibility agent ${tag}`,
    agent_id: seeded.agentId,
    node_id: node.id,
    policy_id: policy.id,
  });
  seeded.project = project.id;
  seeded.agent = agent.id;
  seeded.policy = policy.id;
  await allowedCall(request, seeded.agentId);
  await blockedCall(request, seeded.agentId);
  await allowedCall(request, seeded.agentId);
  await escalatedCall(request, `a11y-judge-${tag}`); // puts a fail-closed row on the pages that get scanned
});

interface View {
  name: string;
  path: () => string;
  title: string;
  /** Extra state to reach before the scan (the page has loaded by then). */
  prepare?: (page: Page) => Promise<void>;
}

const views: View[] = [
  { name: "Overview", path: () => "/", title: "Overview" },
  { name: "Projects", path: () => "/projects", title: "Projects" },
  { name: "Project detail", path: () => `/projects/${seeded.project}`, title: `Accessibility project ${tag}` },
  { name: "Agents", path: () => "/agents", title: "Agents" },
  {
    name: "Agent detail",
    path: () => `/agents/${seeded.agent}`,
    title: `Accessibility agent ${tag}`,
    prepare: async (page) => {
      await expect(page.getByRole("tab").first()).toBeVisible();
      await expect(page.getByRole("button", { name: /^Details/ }).first()).toBeVisible();
    },
  },
  { name: "Connect agent (empty)", path: () => "/agents/new", title: "Connect agent" },
  {
    name: "Connect agent (with preview)",
    path: () => "/agents/new",
    title: "Connect agent",
    prepare: async (page) => {
      await page.getByRole("radio", { name: "Microsoft Agent Framework" }).check();
      await page.getByRole("radio", { name: "Local machine" }).check();
      await page.getByLabel("Name", { exact: true }).fill("Preview Agent");
      await expect(page.getByRole("tab", { name: "agent.py" })).toBeVisible();
    },
  },
  {
    name: "Connect agent (after a failed submit)",
    path: () => "/agents/new",
    title: "Connect agent",
    prepare: async (page) => {
      await page.getByRole("button", { name: "Connect agent" }).click();
      await expect(page.getByRole("alert").filter({ hasText: "need fixing" })).toBeFocused();
    },
  },
  { name: "Edit agent", path: () => `/agents/${seeded.agent}/edit`, title: "Edit agent" },
  { name: "Policies", path: () => "/policies", title: "Policies" },
  {
    name: "Policy detail",
    path: () => `/policies/${seeded.policy}`,
    title: `Accessibility policy ${tag}`,
    prepare: async (page) => {
      await expect(page.getByRole("region", { name: "Contents of policy.yaml" })).toBeVisible();
    },
  },
  { name: "New policy", path: () => "/policies/new", title: "New policy" },
  {
    name: "New policy (after a failed submit)",
    path: () => "/policies/new",
    title: "New policy",
    prepare: async (page) => {
      await page.getByRole("button", { name: "Create policy" }).click();
      await expect(page.getByRole("alert").filter({ hasText: "need fixing" })).toBeFocused();
    },
  },
  { name: "Edit policy", path: () => `/policies/${seeded.policy}/edit`, title: "Edit policy" },
  { name: "Nodes", path: () => "/nodes", title: "Nodes" },
  { name: "Integrations", path: () => "/integrations", title: "Integrations" },
  {
    name: "Activity",
    path: () => "/activity",
    title: "Activity",
    prepare: async (page) => {
      await expect(page.getByRole("button", { name: /^Details/ }).first()).toBeVisible();
    },
  },
  { name: "Outcomes", path: () => "/outcomes", title: "Outcomes" },
  { name: "Not found", path: () => "/no-such-page", title: "Page not found" },
  // ---- with a dialog open ----
  {
    name: "New project dialog (with an error)",
    path: () => "/projects",
    title: "Projects",
    prepare: async (page) => {
      await page.getByRole("button", { name: "New project" }).click();
      const dialog = page.getByRole("dialog", { name: "New project" });
      await dialog.getByRole("button", { name: "Create project" }).click();
      await expect(dialog.getByLabel("Name", { exact: true })).toHaveAttribute("aria-invalid", "true");
    },
  },
  {
    name: "Delete project dialog",
    path: () => `/projects/${seeded.project}`,
    title: `Accessibility project ${tag}`,
    prepare: async (page) => {
      await page.getByRole("button", { name: "Delete" }).click();
      await expect(page.getByRole("dialog", { name: "Delete project" })).toBeVisible();
    },
  },
  {
    name: "Register node dialog",
    path: () => "/nodes",
    title: "Nodes",
    prepare: async (page) => {
      await page.getByRole("button", { name: "Register node" }).first().click();
      await expect(page.getByRole("dialog", { name: "Register node" })).toBeVisible();
    },
  },
  {
    name: "Node policy file dialog",
    path: () => "/nodes",
    title: "Nodes",
    prepare: async (page) => {
      await page.getByRole("button", { name: /^Policy file for/ }).first().click();
      await expect(page.getByRole("dialog").getByRole("region", { name: "Contents of policy.yaml" })).toBeVisible();
    },
  },
  {
    name: "Decision detail",
    path: () => `/activity?agent=${seeded.agentId}`,
    title: "Activity",
    prepare: async (page) => {
      await page.getByRole("button", { name: /^Details/ }).first().click();
      await expect(page.getByRole("dialog", { name: "Decision details" })).toBeVisible();
    },
  },
  {
    name: "Command palette",
    path: () => "/",
    title: "Overview",
    prepare: async (page) => {
      await page.keyboard.press("Control+k");
      await expect(page.getByRole("dialog", { name: "Search and jump to" })).toBeVisible();
      await page.keyboard.type("a");
      await expect(page.getByRole("option").first()).toHaveAttribute("aria-selected", "true");
    },
  },
  {
    name: "Activity chart as a table",
    path: () => `/activity?agent=${seeded.agentId}`,
    title: "Activity",
    prepare: async (page) => {
      const chart = page.getByRole("region", { name: "Decisions over time", exact: true });
      await chart.getByRole("button", { name: "Table" }).click();
      await expect(chart.getByRole("table")).toBeVisible();
    },
  },
];

async function open(page: Page, view: View) {
  await page.goto(view.path());
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(view.title);
  await expect(page.locator(".loading")).toHaveCount(0);
  await view.prepare?.(page);
}

for (const scheme of ["light", "dark"] as const) {
  test.describe(`${scheme} colour scheme`, () => {
    test.use({ colorScheme: scheme });
    for (const view of views) {
      test(`${view.name} has no WCAG 2.2 AA violations`, async ({ page }) => {
        await open(page, view);
        await expectNoA11yViolations(page, `${view.name} (${scheme})`);
      });
    }

    test("narrow screen with the menu open has no WCAG 2.2 AA violations", async ({ page }) => {
      await page.setViewportSize({ width: 320, height: 720 });
      await page.goto("/");
      const menu = page.getByRole("button", { name: "Menu" });
      await expect(menu).toHaveAttribute("aria-expanded", "false");
      await menu.click();
      await expect(menu).toHaveAttribute("aria-expanded", "true");
      await expect(page.getByRole("link", { name: "Activity", exact: true })).toBeVisible();
      await expectNoA11yViolations(page, `narrow menu (${scheme})`);
    });
  });
}

test("every page has one h1, its own title, and landmarks", async ({ page }) => {
  const titles = new Set<string>();
  for (const view of views.slice(0, 18)) {
    await open(page, view);
    await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
    await expect(page).toHaveTitle(`${view.title} · AgentGate Cloud`);
    titles.add(view.title);
    await expect(page.getByRole("main")).toHaveCount(1);
    await expect(page.getByRole("navigation", { name: "Workspace" })).toHaveCount(1);
    await expect(page.getByRole("banner")).toHaveCount(1);
  }
  expect(titles.size).toBeGreaterThan(12);
});

test("following a link moves focus to the new page's heading", async ({ page }) => {
  await page.goto("/");
  for (const name of ["Projects", "Agents", "Policies", "Nodes", "Integrations", "Activity", "Overview"]) {
    await page.getByRole("navigation", { name: "Workspace" }).getByRole("link", { name, exact: true }).click();
    const h1 = page.getByRole("heading", { level: 1, name });
    await expect(h1).toBeFocused();
    await expect(page.getByRole("navigation", { name: "Workspace" }).getByRole("link", { name, exact: true })).toHaveAttribute(
      "aria-current",
      "page",
    );
  }
});

test("pages reflow at 320 CSS px without sideways scrolling", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 720 });
  for (const view of views.slice(0, 18)) {
    await open(page, view);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    expect(overflow, `${view.name} scrolls sideways by ${overflow}px`).toBeLessThanOrEqual(0);
  }
});

test("verdicts are text and icon, never colour alone", async ({ page }) => {
  await page.goto(`/activity?agent=${seeded.agentId}`);
  const table = page.getByRole("region", { name: "Gateway decisions, newest first" });
  await expect(table.getByText("Blocked", { exact: true })).toHaveCount(1);
  await expect(table.getByText("Allowed", { exact: true })).toHaveCount(2);
  // Each badge carries an icon as well as the word.
  expect(await table.locator(".badge svg").count()).toBe(3);
});

test("a chosen theme overrides the system setting, is remembered, and passes axe", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "light" });
  await page.goto("/");
  await page.getByRole("radio", { name: "Dark theme" }).check();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  expect(await page.evaluate(() => getComputedStyle(document.body).backgroundColor)).toBe("rgb(9, 9, 11)");

  await page.reload();
  await expect(page.getByRole("radio", { name: "Dark theme" })).toBeChecked();
  await expect(page.locator(".loading")).toHaveCount(0);
  await expectNoA11yViolations(page, "dark theme chosen on a light system");

  await page.getByRole("radio", { name: "System theme" }).check();
  await expect(page.locator("html")).not.toHaveAttribute("data-theme");
  expect(await page.evaluate(() => getComputedStyle(document.body).backgroundColor)).toBe("rgb(247, 247, 248)");
  expect(await page.evaluate(() => window.localStorage.getItem("agentgate.cloud.theme"))).toBeNull();
});

test("motion stops when the user asks for reduced motion", async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.goto("/activity");
  await expect(page.getByTestId("live-status")).toHaveAttribute("data-stream", "open");
  const animation = await page.locator(".live-dot").evaluate((el) => getComputedStyle(el).animationName);
  expect(animation).toBe("none");
});
