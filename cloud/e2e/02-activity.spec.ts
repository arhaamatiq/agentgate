import { expect, test, type Page } from "@playwright/test";
import { allowedCall, blockedCall, ensureNode, escalatedCall, uid } from "./helpers";

/** Rows of the decisions table for one agent (the block-rate table lists agents too). */
function rows(page: Page, agent: string) {
  return page.getByRole("region", { name: "Gateway decisions, newest first" }).getByRole("row", { name: new RegExp(agent) });
}

// Every decision here is a real /v1/check answered by the gateway and relayed
// to the browser over SSE. Nothing is injected into the page.
test.beforeAll(async ({ request }) => {
  const node = await ensureNode(request);
  expect(node.feed).toBe("enabled");
});

test("a decision appears live, without a reload", async ({ page, request }) => {
  const agent = `live-${uid()}`;
  await page.goto("/activity");
  await expect(page.getByTestId("live-status")).toHaveAttribute("data-stream", "open");
  await page.evaluate(() => {
    (window as unknown as { __sameDocument: boolean }).__sameDocument = true;
  });
  await expect(rows(page, agent)).toHaveCount(0);

  await allowedCall(request, agent);
  const allowed = rows(page, agent);
  await expect(allowed).toHaveCount(1);
  await expect(allowed).toContainText("Allowed");
  await expect(allowed).toContainText("execute_sql");
  await expect(allowed).toContainText("Rules");

  await blockedCall(request, agent);
  await expect(rows(page, agent)).toHaveCount(2);
  // Newest first: the block is the top row of the two.
  await expect(rows(page, agent).first()).toContainText("Blocked");

  expect(await page.evaluate(() => (window as unknown as { __sameDocument?: boolean }).__sameDocument)).toBe(true);
});

test("filters narrow the list and live in the URL", async ({ page, request }) => {
  const a = `filter-a-${uid()}`;
  const b = `filter-b-${uid()}`;
  await allowedCall(request, a);
  await blockedCall(request, a);
  await allowedCall(request, b);

  await page.goto("/activity");
  await expect(rows(page, b)).toHaveCount(1);

  await page.getByLabel("Agent", { exact: true }).selectOption(a);
  await expect(page).toHaveURL(new RegExp(`agent=${a}`));
  await expect(rows(page, a)).toHaveCount(2);
  await expect(rows(page, b)).toHaveCount(0);
  await expect(page.getByTestId("decision-count")).toContainText("Showing 2 of 2 matching decisions");

  await page.getByLabel("Verdict", { exact: true }).selectOption("block");
  await expect(rows(page, a)).toHaveCount(1);
  await expect(rows(page, a)).toContainText("Blocked");

  await page.getByLabel("Tool", { exact: true }).selectOption("execute_sql");
  await page.getByLabel("Time window", { exact: true }).selectOption("5m");
  await page.getByLabel("Node", { exact: true }).selectOption({ index: 1 }); // the gateway these calls went through
  await expect(page).toHaveURL(/node=/);
  await expect(rows(page, a)).toHaveCount(1);

  // A filtered view is a link: reloading keeps it.
  await page.reload();
  await expect(page.getByLabel("Agent", { exact: true })).toHaveValue(a);
  await expect(page.getByLabel("Verdict", { exact: true })).toHaveValue("block");
  await expect(rows(page, a)).toHaveCount(1);

  await page.getByRole("button", { name: "Clear filters" }).click();
  await expect(rows(page, b)).toHaveCount(1);
  await expect(page).not.toHaveURL(/agent=/);
});

test("the detail view shows how a call was decided", async ({ page, request }) => {
  const agent = `detail-${uid()}`;
  const verdict = await blockedCall(request, agent);
  await page.goto(`/activity?agent=${agent}`);
  const row = rows(page, agent);
  const details = row.getByRole("button", { name: /^Details/ });
  await details.click();

  const dialog = page.getByRole("dialog", { name: "Decision details" });
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText("Blocked");
  await expect(dialog).toContainText("Rules (tier 1)");
  await expect(dialog).toContainText(verdict.policy);
  await expect(dialog).toContainText("Operation 'destructive' not in allowed operations");
  await expect(dialog).toContainText("No: a normal decision");
  await expect(dialog.getByRole("region", { name: "Contents of arguments.json" })).toContainText("DROP TABLE sales");
  await expect(dialog).toContainText(verdict.decision_id);

  await dialog.getByRole("button", { name: "Close" }).click();
  await expect(dialog).toBeHidden();
  await expect(details).toBeFocused();
});

test("a call the judge could not decide is shown as a fail-closed block", async ({ page, request }) => {
  const agent = `judge-${uid()}`;
  await escalatedCall(request, agent);
  await page.goto(`/activity?agent=${agent}`);
  const row = rows(page, agent);
  await expect(row).toContainText("Blocked");
  await expect(row).toContainText("Fail-closed");
  // The judge was asked and gave nothing back; the row must not read as its verdict.
  await expect(row).toContainText("LLM judge (no answer)");

  await row.getByRole("button", { name: /^Details/ }).click();
  const dialog = page.getByRole("dialog", { name: "Decision details" });
  await expect(dialog).toContainText("LLM judge (no answer) (tier 2)");
  await expect(dialog).toContainText("judge_unavailable");
  await expect(dialog).toContainText("Yes: blocked because a dependency failed");
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
});

test("long lists are shown a page at a time", async ({ page, request }) => {
  const agent = `many-${uid()}`;
  for (let i = 0; i < 105; i++) await allowedCall(request, agent);
  await page.goto(`/activity?agent=${agent}`);
  await expect(page.getByTestId("decision-count")).toContainText("Showing 100 of 105 matching decisions");
  await expect(rows(page, agent)).toHaveCount(100);
  await page.getByRole("button", { name: "Show 5 more" }).click();
  await expect(rows(page, agent)).toHaveCount(105);
  await expect(page.getByRole("button", { name: /^Show \d+ more/ })).toHaveCount(0);
});

test("pause holds new decisions and resume shows them", async ({ page, request }) => {
  const agent = `pause-${uid()}`;
  await page.goto("/activity");
  await expect(page.getByTestId("live-status")).toHaveAttribute("data-stream", "open");

  await page.getByRole("button", { name: "Pause", exact: true }).click();
  await expect(page.getByTestId("live-status")).toContainText("Paused");
  await allowedCall(request, agent);
  await blockedCall(request, agent);

  const resume = page.getByRole("button", { name: /^Resume/ });
  await expect(resume).toHaveText("Resume (2 new)");
  await expect(rows(page, agent)).toHaveCount(0); // the list did not move

  await resume.click();
  await expect(rows(page, agent)).toHaveCount(2);
  await expect(page.getByTestId("live-status")).toContainText("Live");
});

test("block rate per agent is computed over the loaded window", async ({ page, request }) => {
  const agent = `rate-${uid()}`;
  await allowedCall(request, agent);
  await allowedCall(request, agent);
  await allowedCall(request, agent);
  await blockedCall(request, agent);

  await page.goto(`/activity?agent=${agent}`);
  const stats = page.getByRole("region", { name: "Block rate by agent" });
  const row = stats.getByRole("row", { name: new RegExp(agent) });
  await expect(row.getByRole("cell").nth(0)).toHaveText("4");
  await expect(row.getByRole("cell").nth(1)).toHaveText("1");
  await expect(row.getByRole("cell").nth(2)).toHaveText("25%");
  await expect(page.getByText(/Over the 4 loaded decisions that match the filters above, not all time/)).toBeVisible();
});

test("the chart counts the decisions it shows, and gives them as a table", async ({ page, request }) => {
  const agent = `chart-${uid()}`;
  await allowedCall(request, agent);
  await allowedCall(request, agent);
  await blockedCall(request, agent);
  await page.goto(`/activity?agent=${agent}`);
  const chart = page.getByRole("region", { name: "Decisions over time", exact: true });
  await expect(chart.getByRole("img")).toHaveAttribute("aria-label", /3 decisions, 1 blocked\./);

  await chart.getByRole("button", { name: "Table" }).click();
  await expect(chart.getByRole("button", { name: "Table" })).toHaveAttribute("aria-pressed", "true");
  const table = chart.getByRole("table");
  await expect(table).toBeVisible();
  const sums = await table.locator("tbody tr").evaluateAll((rows) =>
    rows.reduce<[number, number]>(
      ([allowed, blocked], r) => {
        const cells = r.querySelectorAll("td");
        return [allowed + Number(cells[0]?.textContent), blocked + Number(cells[1]?.textContent)];
      },
      [0, 0],
    ),
  );
  expect(sums).toEqual([2, 1]);
});

test("new decisions are announced to screen readers in batches", async ({ page, request }) => {
  const agent = `announce-${uid()}`;
  await page.goto("/activity");
  await expect(page.getByTestId("live-status")).toHaveAttribute("data-stream", "open");
  await allowedCall(request, agent);
  await allowedCall(request, agent);
  await blockedCall(request, agent);
  // One polite announcement for the batch, not three.
  await expect(page.getByTestId("announcer")).toHaveText(/3 new decisions, 1 blocked\./, { timeout: 12_000 });
});

test("an agent's page shows its recent decisions and links to the filtered feed", async ({ page, request }) => {
  const tag = uid();
  const node = await ensureNode(request);
  const project = await request.post("/api/v1/projects", { data: { name: `Activity project ${tag}` } });
  const agentId = `agent-page-${tag}`;
  const created = await request.post("/api/v1/agents", {
    data: {
      project_id: ((await project.json()) as { id: string }).id,
      name: `Feed Agent ${tag}`,
      agent_id: agentId,
      task: "Summarise sales.",
      framework: "microsoft-agent-framework",
      enforcement: "go-gateway",
      deployment: "local",
      node_id: node.id,
      policy_id: null,
    },
  });
  expect(created.status()).toBe(201);
  await allowedCall(request, agentId);
  await blockedCall(request, agentId);

  await page.goto(`/agents/${((await created.json()) as { id: string }).id}`);
  const recent = page.getByRole("region", { name: new RegExp(`most recent decisions for ${agentId}`) });
  await expect(recent.getByRole("row", { name: new RegExp(agentId) })).toHaveCount(2);

  await page.getByRole("link", { name: "Open in Activity" }).click();
  await expect(page).toHaveURL(new RegExp(`/activity\\?agent=${agentId}`));
  await expect(page.getByLabel("Agent", { exact: true })).toHaveValue(agentId);
});

test("the overview reports counts, node health and the latest decisions", async ({ page, request }) => {
  await blockedCall(request, `overview-${uid()}`);
  await page.goto("/");
  const totals = page.getByRole("list", { name: "Workspace totals" });
  await expect(totals.getByRole("link", { name: /Nodes/ })).toContainText(/[1-9]/);
  await expect(page.getByRole("region", { name: "Node health" })).toContainText("Online");
  await expect(page.getByText(/blocked: \d+ of the latest \d+ decisions? loaded/)).toBeVisible();
  await expect(page.getByRole("region", { name: /most recent decisions/ }).getByRole("row").nth(1)).toContainText("Blocked");
});
