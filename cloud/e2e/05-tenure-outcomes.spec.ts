import { expect, test } from "@playwright/test";
import { createAgent, createPolicy, createProject, ensureNode, expectNoA11yViolations, uid } from "./helpers";

test.describe("Tenure qualifications and outcomes", () => {
  test("declares categories, graduates on evidence, resets on model bump, and inspects outcomes and approvals", async ({
    page,
    request,
  }) => {
    const tag = uid();
    const node = await ensureNode(request);
    const policy = await createPolicy(request, `Tenure policy ${tag}`);
    const project = await createProject(request, `Tenure project ${tag}`);
    const agent = await createAgent(request, {
      project_id: project.id,
      name: `IAM Agent ${tag}`,
      agent_id: `iam-${tag}`,
      node_id: node.id,
      policy_id: policy.id,
    });

    // Open the agent detail page and add a category through the UI.
    await page.goto(`/agents/${agent.id}`);
    await expect(page.getByRole("heading", { name: "Earned autonomy" })).toBeVisible();
    await page.getByRole("button", { name: "Add category" }).click();
    await page.getByLabel("Category name").fill("standard_renewal");
    await page.getByLabel("Target error rate (eps)").fill("0.10");
    await page.getByRole("button", { name: "Save category" }).click();
    await expect(page.getByRole("cell", { name: "standard_renewal" })).toBeVisible();
    await expect(page.getByText("Supervised")).toBeVisible();

    // Submit independent verification evidence until standard_renewal graduates.
    let graduated = false;
    for (let i = 0; i < 80 && !graduated; i++) {
      const evRes = await request.post(`/api/v1/agents/${agent.id}/evidence`, {
        data: {
          observation_id: `obs-${tag}-${i}`,
          category: "standard_renewal",
          stream: "observe",
          failed: false,
          source: "verifier",
        },
      });
      expect(evRes.ok()).toBe(true);
      const body = (await evRes.json()) as { categories: { category: string; tier: string }[] };
      graduated = body.categories.some((c) => c.category === "standard_renewal" && c.tier === "autonomous");
    }
    expect(graduated).toBe(true);

    await page.reload();
    await expect(page.getByRole("cell", { name: "standard_renewal" })).toBeVisible();
    await expect(page.getByText("Autonomous")).toBeVisible();
    await expectNoA11yViolations(page, "Agent detail with Tenure table");

    // Bumping the agent's model resets qualification evidence.
    const patchRes = await request.patch(`/api/v1/agents/${agent.id}`, { data: { model: "claude-haiku-5-5" } });
    expect(patchRes.ok()).toBe(true);
    await page.reload();
    await expect(page.getByText("Supervised")).toBeVisible();

    // Record a workflow run and a pending approval, then verify Outcomes page & approval resolution.
    const runRes = await request.post("/api/v1/runs", {
      data: {
        agent_id: agent.agent_id,
        contract_id: `ctr-${tag}`,
        category: "standard_renewal",
        title: `Renew VPN access ${tag}`,
        status: "verified",
        outcome_verified: true,
        unintended_changes: 0,
        human_reviews: 0,
        autonomous: true,
        authority: { requester: "emp-42", policy: policy.name },
        changes: [{ resource: "vpn-eng", action: "renew" }],
        verification: { passed: true, independent_check: "effective_permissions_match" },
        steps: [{ tool: "renew_access", verdict: "allow", tenure_tier: "autonomous" }],
      },
    });
    expect(runRes.ok()).toBe(true);

    const apRes = await request.post("/api/v1/approvals", {
      data: {
        agent_id: agent.agent_id,
        decision_id: `dec-${tag}`,
        tool_name: "grant_admin",
        category: "privileged_admin",
        args_sha256: "0000000000000000000000000000000000000000000000000000000000000001",
        reasoning: "Frozen category requires human approval",
      },
    });
    expect(apRes.ok()).toBe(true);

    await page.goto("/outcomes");
    await expect(page.getByRole("heading", { name: "Outcomes", level: 1 })).toBeVisible();
    await expect(page.getByText(`Renew VPN access ${tag}`)).toBeVisible();
    await expect(page.getByRole("cell", { name: "grant_admin" })).toBeVisible();
    await expectNoA11yViolations(page, "Outcomes with run and pending approval");

    // Inspect workflow outcome drawer.
    await page.getByRole("button", { name: `Inspect workflow Renew VPN access ${tag}` }).click();
    await expect(page.getByRole("heading", { name: "Workflow outcome details" })).toBeVisible();
    await expect(page.getByText("effective_permissions_match")).toBeVisible();
    await page.getByRole("button", { name: "Close" }).click();

    // Approve the pending call.
    await page.getByRole("button", { name: "Approve" }).first().click();
    await page.getByLabel("Reviewer").fill("sec-lead");
    await page.getByRole("button", { name: "Approve call" }).click();
    await expect(page.getByRole("cell", { name: "grant_admin" })).toHaveCount(0);
  });
});
