import { expect, test } from "@playwright/test";
import { allowedCall, blockedCall, createAgent, createProject, ensureNode, tabTo, uid } from "./helpers";

// These tests never click and never call focus(): only Tab, Enter, Space,
// Escape and the arrow keys, the way a keyboard user would move.

const tag = uid();
const agentId = `keyboard-${tag}`;
let agentPath = "";

test.beforeAll(async ({ request }) => {
  const node = await ensureNode(request);
  const project = await createProject(request, `Keyboard project ${tag}`);
  const agent = await createAgent(request, {
    project_id: project.id,
    name: `Keyboard agent ${tag}`,
    agent_id: agentId,
    node_id: node.id,
  });
  agentPath = `/agents/${agent.id}`;
  await allowedCall(request, agentId);
  await blockedCall(request, agentId);
});

test("navigation → Activity → open a decision → close, by keyboard alone", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1, name: "Overview" })).toBeVisible();

  // The first Tab stop is the skip link.
  await page.keyboard.press("Tab");
  await expect(page.getByRole("link", { name: "Skip to main content" })).toBeFocused();

  // Tab to the Activity link in the sidebar and follow it.
  const activity = page.getByRole("navigation", { name: "Workspace" }).getByRole("link", { name: "Activity", exact: true });
  await tabTo(page, activity);
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/activity$/);
  await expect(page.getByRole("heading", { level: 1, name: "Activity" })).toBeFocused();

  // Space toggles Pause; Space again resumes.
  const pause = page.getByRole("button", { name: "Pause", exact: true });
  await tabTo(page, pause);
  await page.keyboard.press("Space");
  await expect(page.getByTestId("live-status")).toContainText("Paused");
  await page.keyboard.press("Space");
  await expect(page.getByTestId("live-status")).not.toContainText("Paused");

  // Narrow to this test's agent with the Agent menu, then open the newest decision.
  const agentFilter = page.getByLabel("Agent", { exact: true });
  await tabTo(page, agentFilter);
  await page.keyboard.type(agentId); // type-ahead picks the matching option of a native <select>
  await expect(agentFilter).toHaveValue(agentId);
  const details = page
    .getByRole("region", { name: "Gateway decisions, newest first" })
    .getByRole("button", { name: /^Details/ })
    .first();
  await tabTo(page, details);
  await page.keyboard.press("Enter");

  const dialog = page.getByRole("dialog", { name: "Decision details" });
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText(agentId);
  // Focus starts inside the dialog, and Tab never reaches the page behind it:
  // a native modal leaves only the dialog (and the browser's own UI) in the tab order.
  expect(await page.evaluate(() => !!document.activeElement?.closest("dialog"))).toBe(true);
  for (let i = 0; i < 8; i++) {
    await page.keyboard.press("Tab");
    const where = await page.evaluate(() => {
      const el = document.activeElement;
      return !el || el === document.body ? "browser" : el.closest("dialog") ? "dialog" : "page";
    });
    expect(where).not.toBe("page");
  }

  // Escape closes it and focus returns to the row's button.
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(details).toBeFocused();
});

test("the skip link jumps past the navigation", async ({ page }) => {
  await page.goto("/projects");
  await expect(page.getByRole("heading", { level: 1, name: "Projects" })).toBeVisible();
  await page.keyboard.press("Tab");
  await expect(page.getByRole("link", { name: "Skip to main content" })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("main")).toBeFocused();
  // The next Tab lands inside the page, not back in the sidebar.
  await page.keyboard.press("Tab");
  expect(await page.evaluate(() => !!document.activeElement?.closest("main"))).toBe(true);
});

test("setup file tabs follow the ARIA tabs keyboard pattern", async ({ page }) => {
  await page.goto(agentPath);
  const tabs = page.getByRole("tablist", { name: "Setup files" }).getByRole("tab");
  await expect(tabs.first()).toBeVisible();
  const count = await tabs.count();
  expect(count).toBeGreaterThanOrEqual(2);

  await tabTo(page, tabs.first());
  await expect(tabs.first()).toHaveAttribute("aria-selected", "true");
  await page.keyboard.press("ArrowRight");
  await expect(tabs.nth(1)).toBeFocused();
  await expect(tabs.nth(1)).toHaveAttribute("aria-selected", "true");
  await expect(tabs.first()).toHaveAttribute("tabindex", "-1");
  await page.keyboard.press("End");
  await expect(tabs.nth(count - 1)).toBeFocused();
  await page.keyboard.press("Home");
  await expect(tabs.first()).toBeFocused();
  await page.keyboard.press("ArrowLeft"); // wraps
  await expect(tabs.nth(count - 1)).toBeFocused();

  // One Tab leaves the tab list: only the selected tab is a tab stop.
  await page.keyboard.press("Tab");
  expect(await page.evaluate(() => document.activeElement?.getAttribute("role"))).not.toBe("tab");
});

test("an agent can be connected without a mouse", async ({ page }) => {
  const name = `Keyboard made ${tag}`;
  await page.goto("/agents/new");
  await expect(page.getByRole("heading", { level: 1, name: "Connect agent" })).toBeVisible();

  // Radio groups: Tab into the group, arrows move, Space selects.
  const framework = page.getByRole("group", { name: "Framework" });
  await tabTo(page, framework.getByRole("radio").first());
  await page.keyboard.press("Space");
  await expect(framework.getByRole("radio", { name: "Microsoft Agent Framework" })).toBeChecked();
  await expect(page.getByRole("group", { name: "Enforcement engine" }).getByRole("radio", { name: "Go Gateway" })).toBeChecked();

  const deployment = page.getByRole("group", { name: "Deployment target" });
  await tabTo(page, deployment.getByRole("radio").first());
  await page.keyboard.press("Space");
  await expect(deployment.getByRole("radio").first()).toBeChecked();

  const project = page.getByLabel("Project", { exact: true });
  await tabTo(page, project);
  await page.keyboard.type(`Keyboard project ${tag}`);
  await expect(project.locator("option:checked")).toHaveText(`Keyboard project ${tag}`);
  await tabTo(page, page.getByLabel("Name", { exact: true }));
  await page.keyboard.type(name);
  await tabTo(page, page.getByRole("button", { name: "Connect agent" }));
  await page.keyboard.press("Enter");

  await expect(page).toHaveURL(/\/agents\/[0-9a-f-]{36}$/);
  await expect(page.getByRole("heading", { level: 1, name })).toBeFocused();
});

test("the command palette jumps to a page and runs an action, by keyboard alone", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1, name: "Overview" })).toBeVisible();

  await page.keyboard.press("Control+k");
  const palette = page.getByRole("dialog", { name: "Search and jump to" });
  await expect(palette).toBeVisible();
  await expect(palette.getByRole("combobox")).toBeFocused();

  // The first match is active; Enter follows it and focus lands on the new page's heading.
  await page.keyboard.type("polic");
  await expect(palette.getByRole("option", { name: "Policies", exact: true })).toHaveAttribute("aria-selected", "true");
  await page.keyboard.press("Enter");
  await expect(palette).toBeHidden();
  await expect(page).toHaveURL(/\/policies$/);
  await expect(page.getByRole("heading", { level: 1, name: "Policies" })).toBeFocused();

  // Arrow keys move through the results; an action opens its form.
  await page.keyboard.press("Control+k");
  await page.keyboard.type("new");
  await page.keyboard.press("ArrowDown");
  await expect(palette.getByRole("option").nth(1)).toHaveAttribute("aria-selected", "true");
  await page.keyboard.press("ArrowUp");
  await expect(palette.getByRole("option").first()).toHaveAttribute("aria-selected", "true");
  await page.keyboard.type(" project");
  await expect(palette.getByRole("combobox")).toHaveValue("new project");
  await page.keyboard.press("Enter");
  await expect(page.getByRole("dialog", { name: "New project" })).toBeVisible();
  await expect(page).toHaveURL(/\/projects$/);
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog", { name: "New project" })).toBeHidden();

  // Escape closes the palette and gives focus back.
  const search = page.getByRole("button", { name: "Search" });
  await tabTo(page, search);
  await page.keyboard.press("Enter");
  await expect(palette).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(palette).toBeHidden();
  await expect(search).toBeFocused();
});
