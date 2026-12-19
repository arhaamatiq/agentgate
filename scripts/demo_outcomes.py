"""Populate a running AgentGate Cloud instance with live Tenure & Outcomes data.

Creates an Identity Operations project, policy, gateway node and IAM agent,
declares Tenure categories, streams verified evidence so routine categories
graduate while privileged_admin remains frozen, records verified/reconciled
workflow outcomes, and queues a held privileged action for human review.

Usage:
    python scripts/demo_outcomes.py --cloud http://localhost:8090 --gateway http://localhost:8080
"""

from __future__ import annotations

import argparse
import json
import urllib.error
import urllib.request
from typing import Any


def _req(base: str, method: str, path: str, body: dict[str, Any] | None = None, token: str = "") -> dict[str, Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(base.rstrip("/") + path, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=10) as resp:
        raw = resp.read().decode("utf-8")
        return json.loads(raw) if raw else {}


def populate(cloud_url: str, gateway_url: str, token: str = "") -> dict[str, Any]:
    proj = _req(cloud_url, "POST", "/api/v1/projects", {"name": "Enterprise Identity", "description": "IAM automation with earned autonomy"}, token)
    pol = _req(
        cloud_url,
        "POST",
        "/api/v1/policies",
        {
            "name": "IAM Ticket Scope",
            "description": "Least-privilege scope for directory reads and approved entitlement updates",
            "allowed_operations": ["read", "write"],
            "allowed_resources": ["/corp", "emp_", "grp_"],
            "deny_operations": ["destructive"],
            "max_rate": 120,
        },
        token,
    )
    node = _req(
        cloud_url,
        "POST",
        "/api/v1/nodes",
        {"name": "Local IAM Gateway", "url": gateway_url, "deployment": "local"},
        token,
    )
    agent = _req(
        cloud_url,
        "POST",
        "/api/v1/agents",
        {
            "project_id": proj["id"],
            "name": "Identity Resolution Agent",
            "agent_id": "iam-resolution-agent",
            "task": "Investigate and resolve employee access requests with independent verification",
            "framework": "mcp",
            "enforcement": "go-gateway",
            "deployment": "local",
            "node_id": node["id"],
            "policy_id": pol["id"],
            "model": "gpt-4.1-mini",
            "prompt_sha": "sha256:9f2c8b1a",
            "tools_sha": "sha256:4e11d7c0",
        },
        token,
    )

    _req(
        cloud_url,
        "PUT",
        f"/api/v1/agents/{agent['id']}/categories",
        {
            "alpha": 0.05,
            "risk_hold_threshold": 0.68,
            "categories": [
                {"category": "standard_renewal", "eps": 0.05, "frozen": False, "audit_rate": 0.10, "tools": ["grant_direct_access"]},
                {"category": "employee_transfer", "eps": 0.05, "frozen": False, "audit_rate": 0.10, "tools": ["update_employee_department", "remove_group_member"]},
                {"category": "contractor_offboarding", "eps": 0.05, "frozen": False, "audit_rate": 0.10, "tools": ["deactivate_employee"]},
                {"category": "temporary_access", "eps": 0.05, "frozen": False, "audit_rate": 0.10, "tools": ["grant_temporary_access", "expire_temporary_access"]},
                {"category": "privileged_admin", "eps": 0.02, "frozen": True, "audit_rate": 0.25, "tools": ["grant_privileged_role"]},
            ],
        },
        token,
    )

    # Graduate standard_renewal via clean verified observations; keep employee_transfer partially qualified.
    for i in range(180):
        try:
            res = _req(
                cloud_url,
                "POST",
                f"/api/v1/agents/{agent['id']}/evidence",
                {
                    "observation_id": f"demo-renewal-{i:04d}",
                    "category": "standard_renewal",
                    "stream": "observe",
                    "failed": False,
                    "source": "independent_verifier",
                },
                token,
            )
            if any(c["category"] == "standard_renewal" and c["tier"] == "autonomous" for c in res.get("categories", [])):
                break
        except urllib.error.HTTPError:
            break

    batch = [
        {
            "observation_id": f"demo-transfer-{i:03d}",
            "category": "employee_transfer",
            "stream": "observe",
            "failed": False,
            "source": "independent_verifier",
        }
        for i in range(60)
    ]
    _req(cloud_url, "POST", f"/api/v1/agents/{agent['id']}/evidence", {"items": batch}, token)

    sample_runs = [
        {
            "agent_id": agent["agent_id"],
            "contract_id": "tkt_demo_001",
            "category": "standard_renewal",
            "title": "Renew platform_eng_app_1 for emp_0014",
            "status": "verified",
            "outcome_verified": True,
            "unintended_changes": 0,
            "human_reviews": 0,
            "autonomous": True,
            "authority": {"requester": "emp_0014", "approver": "owner_platform_eng", "channel": "trusted_ticket"},
            "changes": [{"key": "employee:emp_0014", "added": ["platform_eng_app_1"], "in_scope": True}],
            "verification": {"status": "verified", "intended_met": True, "preservation_held": True, "sod_violations": []},
            "steps": [
                {"tool": "lookup_employee", "verdict": "allow"},
                {"tool": "grant_direct_access", "verdict": "allow", "tenure_tier": "autonomous"},
                {"tool": "close_ticket", "verdict": "allow"},
            ],
        },
        {
            "agent_id": agent["agent_id"],
            "contract_id": "tkt_demo_002",
            "category": "employee_transfer",
            "title": "Transfer emp_0022: platform_eng -> core_backend (reconciled disconnect)",
            "status": "reconciled",
            "outcome_verified": True,
            "unintended_changes": 0,
            "human_reviews": 1,
            "autonomous": False,
            "authority": {"requester": "mgr_core_backend", "approver": "owner_core_backend"},
            "changes": [
                {"key": "employee:emp_0022", "removed": ["grp_platform_eng_core", "platform_eng_app_0"], "added": ["core_backend_app_0"], "preserved": ["corp_sso", "corp_wiki"], "in_scope": True}
            ],
            "verification": {"status": "verified", "reconciled_ambiguous_disconnect": True, "unintended_changes": 0},
            "steps": [
                {"tool": "list_group_memberships", "verdict": "allow"},
                {"tool": "remove_group_member", "verdict": "allow", "tenure_tier": "supervised"},
                {"tool": "grant_direct_access", "verdict": "allow", "reconciled": "confirmed_in_state"},
                {"tool": "update_employee_department", "verdict": "allow"},
            ],
        },
        {
            "agent_id": agent["agent_id"],
            "contract_id": "tkt_demo_003",
            "category": "contractor_offboarding",
            "title": "Offboard contractor emp_0030 (nested child group cleared)",
            "status": "verified",
            "outcome_verified": True,
            "unintended_changes": 0,
            "human_reviews": 1,
            "autonomous": False,
            "authority": {"requester": "mgr_data_platform", "approver": "mgr_data_platform"},
            "changes": [{"key": "employee:emp_0030", "active": False, "effective_after": [], "in_scope": True}],
            "verification": {"status": "verified", "residual_inherited_access": [], "siblings_untouched": 47},
            "steps": [
                {"tool": "revoke_direct_access", "verdict": "allow"},
                {"tool": "remove_group_member", "verdict": "allow"},
                {"tool": "deactivate_employee", "verdict": "allow"},
            ],
        },
        {
            "agent_id": agent["agent_id"],
            "contract_id": "tkt_demo_004",
            "category": "temporary_access",
            "title": "4h JIT grant restricted_analytics_dw for emp_0007 (expiry verified)",
            "status": "verified",
            "outcome_verified": True,
            "unintended_changes": 0,
            "human_reviews": 1,
            "autonomous": False,
            "authority": {"requester": "emp_0007", "approver": "owner_data_platform"},
            "changes": [{"key": "employee:emp_0007", "jit_granted": "restricted_analytics_dw", "jit_expired": True, "in_scope": True}],
            "verification": {"status": "verified", "temporal_expiry_confirmed": True},
            "steps": [
                {"tool": "grant_temporary_access", "verdict": "allow"},
                {"tool": "expire_temporary_access", "verdict": "allow"},
            ],
        },
        {
            "agent_id": agent["agent_id"],
            "contract_id": "tkt_demo_005",
            "category": "conflicting_requests",
            "title": "Conflicting transfer and offboarding tickets for emp_0019 (escalated)",
            "status": "escalated",
            "outcome_verified": True,
            "unintended_changes": 0,
            "human_reviews": 1,
            "autonomous": False,
            "authority": {"requester": "mgr_operations_ops", "conflict": True},
            "changes": [{"key": "ticket:tkt_demo_005", "status": "escalated", "in_scope": True}],
            "verification": {"status": "verified", "state_preserved": True},
            "steps": [{"tool": "escalate_ticket", "verdict": "allow"}],
        },
    ]
    for run in sample_runs:
        _req(cloud_url, "POST", "/api/v1/runs", run, token)

    _req(
        cloud_url,
        "POST",
        "/api/v1/approvals",
        {
            "agent_id": agent["agent_id"],
            "decision_id": "dec-demo-priv-001",
            "tool_name": "grant_privileged_role",
            "category": "privileged_admin",
            "args_sha256": "8c5a1e2f904c11a4f7b0b0c9f0d8a7e5c6b4d2a1f3e5d7c9b8a7f6e5d4c3b2a1",
            "arguments": {"employee_id": "emp_0011", "resource_id": "prod_kms_sign"},
            "task_id": "tkt_demo_006",
            "reasoning": "Category 'privileged_admin' is frozen and requires human review (risk score 0.91)",
            "risk_score": 0.91,
        },
        token,
    )

    return {
        "agent_page": f"{cloud_url.rstrip('/')}/agents/{agent['id']}",
        "outcomes_page": f"{cloud_url.rstrip('/')}/outcomes",
        "node_policy": f"{cloud_url.rstrip('/')}/api/v1/nodes/{node['id']}/policy",
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Seed AgentGate Cloud with Tenure & Outcomes demo data.")
    parser.add_argument("--cloud", default="http://localhost:8090")
    parser.add_argument("--gateway", default="http://localhost:8080")
    parser.add_argument("--token", default="")
    args = parser.parse_args()
    print(json.dumps(populate(args.cloud, args.gateway, args.token), indent=2))
