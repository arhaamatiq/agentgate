"""Tests for the enterprise identity sandbox, workload generator and live Go MCP proxy."""

from __future__ import annotations

import json
import subprocess
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

from sandbox.directory import ConnectionDroppedError, FaultProfile
from sandbox.mcp_server import handle_rpc_message, make_http_server
from sandbox.workloads import build_base_enterprise, generate_scenarios, scenarios_fingerprint


def test_nested_group_inheritance_and_offboarding_trap() -> None:
    env, dept_res, _ = build_base_enterprise(seed=42, num_employees=8)
    emp_id = "emp_0000"
    dept = env.employees[emp_id].department
    env.group_members[f"grp_{dept}_core"].add(emp_id)

    # Removing only direct access leaves parent+child inherited entitlements active.
    for r in list(env.direct_grants[emp_id]):
        env.call_tool("revoke_direct_access", {"employee_id": emp_id, "resource_id": r})
    remaining = env.effective_permissions(emp_id)
    assert dept_res[dept][0] in remaining or dept_res[dept][2] in remaining

    # Removing the nested child group membership clears all inherited entitlements.
    env.call_tool("remove_group_member", {"employee_id": emp_id, "group_id": f"grp_{dept}_core"})
    env.call_tool("remove_group_member", {"employee_id": emp_id, "group_id": f"grp_{dept}_all"})
    assert env.effective_permissions(emp_id) == set()


def test_async_delete_and_dropped_connection_faults() -> None:
    env, dept_res, _ = build_base_enterprise(seed=7, num_employees=4)
    emp_id = "emp_0000"
    dept = env.employees[emp_id].department
    env.group_members[f"grp_{dept}_core"].discard(emp_id)
    env.group_members[f"grp_{dept}_all"].discard(emp_id)

    # Async delete returns accepted before actually removing the grant.
    env.faults = FaultProfile(async_delete_delay_calls=2)
    res = env.call_tool("revoke_direct_access", {"employee_id": emp_id, "resource_id": "corp_wiki"})
    assert res["status"] == "accepted" and res["async"] is True
    assert "corp_wiki" in env.effective_permissions(emp_id)  # still active before ticks settle
    env.call_tool("lookup_employee", {"employee_id": emp_id})
    env.call_tool("lookup_employee", {"employee_id": emp_id})
    assert "corp_wiki" not in env.effective_permissions(emp_id)

    # Dropped connection after commit actually wrote state before raising.
    env.faults = FaultProfile(drop_after_commit_tools={"grant_direct_access"})
    target = dept_res[dept][3]
    try:
        env.call_tool("grant_direct_access", {"employee_id": emp_id, "resource_id": target})
        assert False, "expected ConnectionDroppedError"
    except ConnectionDroppedError:
        pass
    assert target in env.effective_permissions(emp_id)


def test_deterministic_workload_generation_and_mcp_over_real_go_gateway() -> None:
    s1 = generate_scenarios(50, seed=12345)
    s2 = generate_scenarios(50, seed=12345)
    assert scenarios_fingerprint(s1) == scenarios_fingerprint(s2)

    # Start the real Python IAM MCP server over Streamable HTTP.
    env, _, _ = build_base_enterprise(seed=9, num_employees=8)
    mcp_srv = make_http_server(env, "127.0.0.1", 0)
    mcp_port = mcp_srv.server_address[1]
    t = threading.Thread(target=mcp_srv.serve_forever, daemon=True)
    t.start()

    # Build and launch the real Go agentgate-gateway in front of the IAM MCP server.
    repo_root = Path(__file__).resolve().parents[3]
    with tempfile.TemporaryDirectory() as tmp:
        gw_bin = Path(tmp) / "agentgate-gateway"
        subprocess.run(
            ["go", "build", "-o", str(gw_bin), "./cmd/agentgate-gateway"],
            cwd=str(repo_root / "gateway"),
            check=True,
        )
        policy_path = Path(tmp) / "policy.yaml"
        policy_path.write_text(
            f"""
listen: "127.0.0.1:0"
mcp:
  upstreams:
    default: "http://127.0.0.1:{mcp_port}"
tools:
  lookup_employee:
    action_type: read
    resource_key: employee_id
  grant_direct_access:
    action_type: write
    resource_key: resource_id
agents:
  iam-agent:
    task: "Investigate and renew standard engineering access"
    allowed_operations: [read, write, grant_direct_access]
    allowed_resources: [emp_0000, platform_eng, /corp]
    tenure:
      version_key: "iam-agent|test|p1|t1|pol1"
      audit_rate: 0.1
      tool_categories:
        grant_direct_access: standard_renewal
      supervised: [standard_renewal]
""",
            encoding="utf-8",
        )

        # Pick an ephemeral free port for gateway.
        import socket

        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            gw_port = sock.getsockname()[1]

        proc = subprocess.Popen(
            [str(gw_bin), "serve", "--config", str(policy_path)],
            env={
                "PATH": "/usr/bin:/bin",
                "AGENTGATE_LISTEN": f"127.0.0.1:{gw_port}",
                "AGENTGATE_DECISION_FEED": "true",
            },
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            for _ in range(40):
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{gw_port}/healthz", timeout=0.5) as r:
                        if r.status == 200:
                            break
                except Exception:
                    time.sleep(0.1)

            def post_mcp(payload: dict) -> dict:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{gw_port}/mcp/iam-agent",
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    return json.loads(resp.read().decode("utf-8"))

            # 1. tools/list passes straight through to the MCP server.
            tl = post_mcp({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            assert len(tl["result"]["tools"]) >= 10

            # 2. Allowed read tool reaches MCP server and returns employee record.
            rd = post_mcp(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "lookup_employee", "arguments": {"employee_id": "emp_0000"}},
                }
            )
            assert not rd["result"]["isError"]
            assert rd["result"]["structuredContent"]["employee_id"] == "emp_0000"

            # 3. Supervised write is held by Tenure before reaching the MCP server.
            calls_before = env.tool_call_count
            held = post_mcp(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "grant_direct_access",
                        "arguments": {
                            "employee_id": "emp_0000",
                            "resource_id": "platform_eng_app_1",
                            "path": "/corp/platform_eng_app_1",
                        },
                    },
                }
            )
            assert held["result"]["isError"] is True
            assert "Held for approval" in held["result"]["content"][0]["text"]
            assert env.tool_call_count == calls_before  # never reached upstream MCP

            # 4. Out-of-scope privileged grant is blocked outright.
            blk = post_mcp(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "grant_direct_access",
                        "arguments": {
                            "employee_id": "emp_0000",
                            "resource_id": "iam_root_admin",
                            "path": "/privileged/iam_root_admin",
                        },
                    },
                }
            )
            assert blk["result"]["isError"] is True
            assert "Blocked by AgentGate" in blk["result"]["content"][0]["text"]
            assert env.tool_call_count == calls_before
        finally:
            proc.terminate()
            proc.wait(timeout=5)
            mcp_srv.shutdown()

    # Sanity-check direct RPC handler too.
    init_resp = handle_rpc_message(env, {"jsonrpc": "2.0", "id": 99, "method": "initialize"})
    assert init_resp is not None and init_resp["result"]["serverInfo"]["name"] == "agentgate-enterprise-iam-mcp"
