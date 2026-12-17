import { expect, test, type APIRequestContext } from "@playwright/test";
import { GATEWAY, uid } from "./helpers";

// The path a new user takes, through the UI only: project, node, agent, policy.
// Serial: each step builds on the one before.
test.describe.configure({ mode: "serial" });

const tag = uid();
const projectName = `Research Infrastructure ${tag}`;
const agentName = `Research Agent ${tag}`;
const agentId = `research-agent-${tag}`;
const policyName = `Read-only reporting ${tag}`;
const nodeName = `Local gateway ${tag}`;

/** Free the suite's gateway URL so the UI can register it (a reused local stack may already hold it). */
async function forgetGatewayNode(request: APIRequestContext) {
  const { nodes } = (await (await request.get("/api/v1/nodes")).json()) as { nodes: { id: string; url: string }[] };
  for (const node of nodes.filter((n) => n.url === GATEWAY)) {
    const { agents } = (await (await request.get("/api/v1/agents")).json()) as {
      agents: { id: string; node_id: string | null }[];
    };
    for (const a of agents.filter((x) => x.node_id === node.id)) {
      expect((await request.patch(`/api/v1/agents/${a.id}`, { data: { node_id: null } })).ok()).toBeTruthy();
    }
    expect((await request.delete(`/api/v1/nodes/${node.id}`)).status()).toBe(204);
  }
}

test("create a project", async ({ page }) => {
  await page.goto("/projects");
  const trigger = page.getByRole("button", { name: "New project" });
  await trigger.click();
  const dialog = page.getByRole("dialog", { name: "New project" });
  await expect(dialog).toBeVisible();

  // An empty name is caught, and the message is tied to the field.
  await dialog.getByRole("button", { name: "Create project" }).click();
  const name = dialog.getByLabel("Name", { exact: true });
  await expect(name).toHaveAttribute("aria-invalid", "true");
  await expect(name).toHaveAccessibleDescription(/Give the project a name/);

  await name.fill(projectName);
  await dialog.getByLabel(/^Description/).fill("Agents that gather and summarise research.");
  await dialog.getByRole("button", { name: "Create project" }).click();

  await expect(dialog).toBeHidden();
  await expect(page.getByRole("link", { name: projectName })).toBeVisible();
  await expect(trigger).toBeFocused(); // focus goes back to what opened the dialog
});

test("register the local gateway as a node and see it online with its feed on", async ({ page, request }) => {
  await forgetGatewayNode(request);
  await page.goto("/nodes");
  await page.getByRole("button", { name: "Register node" }).first().click();
  const dialog = page.getByRole("dialog", { name: "Register node" });

  await dialog.getByLabel("Name", { exact: true }).fill(nodeName);
  await dialog.getByLabel("Gateway URL").fill("not a url");
  await dialog.getByRole("button", { name: "Register node" }).click();
  await expect(dialog.getByLabel("Gateway URL")).toHaveAttribute("aria-invalid", "true");

  await dialog.getByLabel("Gateway URL").fill(GATEWAY);
  await dialog.getByLabel("Deployment target").selectOption("local");
  await dialog.getByRole("button", { name: "Register node" }).click();
  await expect(dialog).toBeHidden();

  const row = page.getByRole("row", { name: new RegExp(nodeName) });
  await expect(row).toBeVisible();
  await expect(row.getByText("Online")).toBeVisible();
  await expect(row.getByText("Feed on")).toBeVisible();
  await expect(row).toContainText("state ok");

  // A fresh probe on demand.
  await row.getByRole("button", { name: `Check now: ${nodeName}` }).click();
  await expect(page.getByTestId("announcer")).toHaveText(new RegExp(`${nodeName} is online`));
});

test("connect a Microsoft Agent Framework agent on the Go gateway", async ({ page }) => {
  await page.goto("/projects");
  await page.getByRole("link", { name: projectName }).click();
  await expect(page.getByRole("heading", { level: 1, name: projectName })).toBeVisible();
  await page.getByRole("link", { name: "Connect agent" }).first().click();
  await expect(page).toHaveURL(/\/agents\/new\?project=/);
  await expect(page.getByRole("heading", { level: 1, name: "Connect agent" })).toBeFocused();

  const framework = page.getByRole("group", { name: "Framework" });
  const enforcement = page.getByRole("group", { name: "Enforcement engine" });
  const deployment = page.getByRole("group", { name: "Deployment target" });

  await framework.getByRole("radio", { name: "Microsoft Agent Framework" }).check();
  // The registry says this framework only works through the gateway: it is picked, the other is ruled out.
  await expect(enforcement.getByRole("radio", { name: "Go Gateway" })).toBeChecked();
  await expect(enforcement.getByRole("radio", { name: "Python SDK" })).toBeDisabled();
  await expect(enforcement.getByText("Not supported by Microsoft Agent Framework.")).toBeVisible();
  // Planned targets are listed but cannot be picked.
  await expect(deployment.getByRole("radio", { name: "AWS" })).toBeDisabled();
  await expect(deployment.getByRole("radio", { name: "Google Cloud" })).toBeDisabled();
  await expect(deployment.getByText("Planned: not available yet.").first()).toBeVisible();
  await deployment.getByRole("radio", { name: "Local machine" }).check();

  await expect(page.getByLabel("Project", { exact: true })).not.toHaveValue("");
  await page.getByLabel("Name", { exact: true }).fill(agentName);
  await expect(page.getByLabel("Agent ID")).toHaveValue(agentId); // suggested from the name
  await page.getByLabel(/^Task/).fill("Gather sources and summarise them for the research team.");
  await page.getByLabel(/^Node/).selectOption({ label: `${nodeName} (Local machine)` });

  // The preview is generated by the server for exactly this selection.
  const preview = page.getByRole("complementary", { name: "Configuration preview" });
  await expect(preview.getByTestId("preview-summary")).toHaveText("Microsoft Agent Framework · Go Gateway · Local machine");
  await preview.getByRole("tab", { name: "agent.py" }).click();
  await expect(preview.getByRole("tabpanel")).toContainText("agentgate_middleware");
  await expect(preview.getByRole("tabpanel")).toContainText(agentId);

  await page.getByRole("button", { name: "Connect agent" }).click();
  await expect(page).toHaveURL(/\/agents\/[0-9a-f-]{36}$/);
  await expect(page.getByRole("heading", { level: 1, name: agentName })).toBeVisible();

  // The saved agent shows the same generated files.
  const files = page.getByRole("tablist", { name: "Setup files" });
  await expect(files.getByRole("tab", { name: "requirements.txt" })).toBeVisible();
  await files.getByRole("tab", { name: "agent.py" }).click();
  await expect(page.getByRole("tabpanel")).toContainText(`agent_id="${agentId}"`);
  await expect(page.getByRole("tabpanel")).toContainText(GATEWAY);
});

test("an incompatible combination cannot be selected", async ({ page }) => {
  await page.goto("/agents/new");
  const framework = page.getByRole("group", { name: "Framework" });
  const enforcement = page.getByRole("group", { name: "Enforcement engine" });
  const deployment = page.getByRole("group", { name: "Deployment target" });
  const sdk = enforcement.getByRole("radio", { name: "Python SDK" });

  await framework.getByRole("radio", { name: "MCP" }).check();
  await expect(sdk).toBeDisabled();
  await expect(enforcement.getByText("Not supported by MCP.")).toBeVisible();

  // A framework that supports both leaves the choice open.
  await framework.getByRole("radio", { name: "OpenAI SDK" }).check();
  await expect(sdk).toBeEnabled();
  await sdk.check();
  // In-process enforcement has no gateway, so there is nothing to deploy and no node to pick.
  await expect(deployment.getByRole("radio", { name: "Local machine" })).toBeDisabled();
  await expect(deployment.getByText(/Not needed: Python SDK runs inside the agent's own process/).first()).toBeVisible();
  await expect(page.getByLabel(/^Node/)).toHaveCount(0);

  // Switching to a gateway-only framework drops the SDK and takes the gateway.
  await framework.getByRole("radio", { name: "Microsoft Agent Framework" }).check();
  await expect(enforcement.getByRole("radio", { name: "Go Gateway" })).toBeChecked();
  await expect(sdk).toBeDisabled();
  await expect(deployment.getByRole("radio", { name: "Local machine" })).toBeEnabled();

  // Submitting an incomplete form lists what is missing and moves focus there.
  await page.getByRole("button", { name: "Connect agent" }).click();
  const summary = page.getByRole("alert").filter({ hasText: "need fixing" });
  await expect(summary).toBeFocused();
  await expect(summary).toContainText("Choose a deployment target.");
  await expect(summary).toContainText("Give the agent a name.");
});

test("write a policy, assign it, and read the generated YAML", async ({ page }) => {
  await page.goto("/policies");
  await page.getByRole("link", { name: "New policy" }).first().click();
  await expect(page.getByRole("heading", { level: 1, name: "New policy" })).toBeVisible();

  // A policy that allows nothing is rejected before it is sent.
  await page.getByLabel("Name", { exact: true }).fill(policyName);
  await page.getByRole("button", { name: "Create policy" }).click();
  await expect(page.getByRole("alert").filter({ hasText: "needs fixing" })).toContainText("Allow at least one operation");

  const allowed = page.getByRole("group", { name: "Allowed operations" });
  await allowed.getByRole("checkbox", { name: "read", exact: true }).check();
  await allowed.getByLabel(/^Other operations/).fill("restart_service");
  await page.getByLabel(/^Resources/).fill("sales\norders\n/reports");
  await page.getByRole("group", { name: "Denied operations" }).getByRole("checkbox", { name: "destructive", exact: true }).check();
  await page.getByLabel("Calls per minute").fill("120");
  await page.getByRole("button", { name: "Create policy" }).click();

  await expect(page.getByRole("heading", { level: 1, name: policyName })).toBeVisible();
  const yaml = page.getByRole("region", { name: "Contents of policy.yaml" });
  await expect(yaml).toContainText("allowed_operations: [read, restart_service]");
  await expect(yaml).toContainText("allowed_resources: [sales, orders, /reports]");
  await expect(yaml).toContainText("deny_operations: [destructive]");
  await expect(yaml).toContainText("max_rate: 120");
  await expect(page.getByText("Not assigned to any agent")).toBeVisible();

  // Assign it to the agent.
  await page.goto("/agents");
  await page.getByRole("link", { name: agentName }).click();
  await page.getByRole("link", { name: "Edit" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Edit agent" })).toBeVisible();
  await page.getByLabel(/^Policy/).selectOption({ label: policyName });
  await page.getByRole("button", { name: "Save changes" }).click();
  await expect(page.getByRole("heading", { level: 1, name: agentName })).toBeVisible();
  await expect(page.getByRole("link", { name: policyName })).toBeVisible();

  // The agent's setup now carries its policy entry...
  await page.getByRole("tablist", { name: "Setup files" }).getByRole("tab", { name: "policy.yaml" }).click();
  await expect(page.getByRole("tabpanel")).toContainText(`${agentId}:`);
  await expect(page.getByRole("tabpanel")).toContainText("allowed_resources: [sales, orders, /reports]");

  // ...the policy lists the agent...
  await page.getByRole("link", { name: policyName }).click();
  await expect(page.getByRole("link", { name: agentName })).toBeVisible();

  // ...and the node's complete policy file includes it.
  await page.goto("/nodes");
  await page.getByRole("button", { name: `Policy file for ${nodeName}` }).click();
  const dialog = page.getByRole("dialog", { name: `Policy file for ${nodeName}` });
  await expect(dialog.getByRole("region", { name: "Contents of policy.yaml" })).toContainText(`${agentId}:`);
  await dialog.getByRole("button", { name: "Close" }).click();
  await expect(dialog).toBeHidden();
});

test("deleting something still in use explains what to do", async ({ page }) => {
  // A project with agents.
  await page.goto("/projects");
  await page.getByRole("link", { name: projectName }).click();
  await page.getByRole("button", { name: "Delete" }).click();
  const projectDialog = page.getByRole("dialog", { name: "Delete project" });
  await projectDialog.getByRole("button", { name: "Delete project" }).click();
  await expect(projectDialog.getByRole("alert")).toContainText("This project still has agents");
  await projectDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(projectDialog).toBeHidden();

  // A policy assigned to an agent.
  await page.goto("/policies");
  await page.getByRole("link", { name: policyName }).click();
  await page.getByRole("button", { name: "Delete" }).click();
  const policyDialog = page.getByRole("dialog", { name: "Delete policy" });
  await policyDialog.getByRole("button", { name: "Delete policy" }).click();
  await expect(policyDialog.getByRole("alert")).toContainText("assigned to one or more agents");
  await page.keyboard.press("Escape");
  await expect(policyDialog).toBeHidden();
});
