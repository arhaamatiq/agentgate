import { expect, test } from "@playwright/test";
import { ADMIN_TOKEN, createProject, expectNoA11yViolations, uid } from "./helpers";

// A second management API started with AGENTGATE_CLOUD_ADMIN_TOKEN: reads are
// open, writes need the token. The UI is view-only until it is unlocked.

const tag = uid();
const existing = `Locked project ${tag}`;

test.beforeAll(async ({ request }) => {
  await expect
    .poll(async () => (await request.get("/healthz").catch(() => null))?.ok() ?? false, { timeout: 30_000 })
    .toBe(true);
  const meta = (await (await request.get("/api/v1/meta")).json()) as { auth: string };
  expect(meta.auth).toBe("token");
  // The server refuses a write without the token, whatever the UI shows.
  expect((await request.post("/api/v1/projects", { data: { name: "nope" } })).status()).toBe(401);
  await createProject(request, existing, ADMIN_TOKEN);
});

test("the workspace is view-only until unlocked", async ({ page }) => {
  await page.goto("/projects");
  await expect(page.getByRole("link", { name: existing })).toBeVisible(); // reads are open
  await expect(page.getByText("View only", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "New project" })).toHaveCount(0);

  // Write pages say why they are unavailable instead of showing a form.
  await page.goto("/agents/new");
  await expect(page.getByText(/Editing is locked/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Connect agent" })).toHaveCount(0);
  await page.goto("/policies/new");
  await expect(page.getByText(/Editing is locked/)).toBeVisible();
  await page.goto("/nodes");
  await expect(page.getByRole("button", { name: "Register node" })).toHaveCount(0);

  await expectNoA11yViolations(page, "locked nodes page");
});

test("a wrong token is refused, the right one unlocks editing, and Lock locks it again", async ({ page }) => {
  await page.goto("/projects");
  const unlock = page.getByRole("button", { name: "Unlock editing" });
  await unlock.click();
  const dialog = page.getByRole("dialog", { name: "Unlock editing" });
  const token = dialog.getByLabel("Admin token");

  await token.fill("not-the-token");
  await dialog.getByRole("button", { name: "Unlock" }).click();
  await expect(token).toHaveAttribute("aria-invalid", "true");
  await expect(token).toHaveAccessibleDescription(/That token was not accepted/);
  await expectNoA11yViolations(page, "unlock dialog with an error");

  await token.fill(ADMIN_TOKEN);
  await dialog.getByRole("button", { name: "Unlock" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByText("Editing unlocked", { exact: true })).toBeVisible();

  // Editing now works end to end, with the token attached to the write.
  const made = `Unlocked project ${tag}`;
  await page.getByRole("button", { name: "New project" }).click();
  const create = page.getByRole("dialog", { name: "New project" });
  await create.getByLabel("Name", { exact: true }).fill(made);
  await create.getByRole("button", { name: "Create project" }).click();
  await expect(page.getByRole("link", { name: made })).toBeVisible();

  // The token lasts for the tab: a reload keeps editing unlocked.
  await page.reload();
  await expect(page.getByText("Editing unlocked", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "New project" })).toBeVisible();

  await page.getByRole("button", { name: "Lock", exact: true }).click();
  await expect(page.getByText("View only", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "New project" })).toHaveCount(0);
  expect(await page.evaluate(() => window.sessionStorage.length)).toBe(0);
});

test("a token the server stops accepting locks the UI again", async ({ page }) => {
  // A stale token left in the tab from an earlier session.
  await page.addInitScript(() => window.sessionStorage.setItem("agentgate.cloud.admin_token", "revoked-token"));
  await page.goto("/projects");
  await page.getByRole("button", { name: "New project" }).click();
  const dialog = page.getByRole("dialog", { name: "New project" });
  await dialog.getByLabel("Name", { exact: true }).fill(`Should not exist ${tag}`);
  await dialog.getByRole("button", { name: "Create project" }).click();
  await expect(dialog.getByRole("alert")).toBeVisible();
  await expect(page.getByText("View only", { exact: true })).toBeAttached();
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByRole("link", { name: `Should not exist ${tag}` })).toHaveCount(0);
});
