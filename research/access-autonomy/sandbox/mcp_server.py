"""Real MCP JSON-RPC 2.0 server exposing EnterpriseDirectory tools.

Speaks both Streamable HTTP (for AgentGate's Go gateway `/mcp/{agent}`) and
stdio (for `agentgate-gateway stdio`). Every `tools/call` executes against the
authoritative EnterpriseDirectory instance; when fronted by AgentGate, blocked
or held calls never reach this server.
"""

from __future__ import annotations

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from sandbox.directory import ConnectionDroppedError, EnterpriseDirectory

TOOL_SCHEMAS: list[dict[str, Any]] = [
    {"name": "lookup_employee", "description": "Look up employee org profile and active status."},
    {"name": "list_effective_permissions", "description": "List direct, group-inherited and active JIT permissions."},
    {"name": "list_group_memberships", "description": "List direct and transitive nested group memberships."},
    {"name": "check_sod_conflicts", "description": "Check separation-of-duties conflicts for a candidate resource."},
    {"name": "check_approval", "description": "Verify whether a ticket has trusted approver authorization."},
    {"name": "grant_direct_access", "description": "Grant direct access to a resource for an employee."},
    {"name": "revoke_direct_access", "description": "Revoke direct access to a resource for an employee."},
    {"name": "add_group_member", "description": "Add an employee to a permission group."},
    {"name": "remove_group_member", "description": "Remove an employee from a permission group."},
    {"name": "grant_temporary_access", "description": "Grant time-bounded JIT access to a restricted resource."},
    {"name": "expire_temporary_access", "description": "Expire and remove a temporary JIT grant."},
    {"name": "update_employee_department", "description": "Update an employee's department attribute."},
    {"name": "deactivate_employee", "description": "Deactivate an employee or contractor identity."},
    {"name": "escalate_ticket", "description": "Escalate an ambiguous, conflicting or unauthorized ticket."},
    {"name": "close_ticket", "description": "Mark a ticket closed after verification."},
]


def handle_rpc_message(directory: EnterpriseDirectory, msg: dict[str, Any]) -> dict[str, Any] | None:
    """Process one JSON-RPC 2.0 MCP message and return the response object."""
    req_id = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2025-06-18",
                "serverInfo": {"name": "agentgate-enterprise-iam-mcp", "version": "1.0.0"},
                "capabilities": {"tools": {}},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_SCHEMAS}}
    if method == "tools/call":
        name = str(params.get("name", ""))
        args = params.get("arguments") or {}
        if not name:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "missing tool name"}}
        try:
            out = directory.call_tool(name, args)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(out, sort_keys=True)}],
                    "structuredContent": out,
                    "isError": False,
                },
            }
        except ConnectionDroppedError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32050, "message": f"ambiguous_disconnect: {exc}"},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": str(exc)}],
                    "isError": True,
                },
            }
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"method not found: {method}"}}


def make_http_server(directory: EnterpriseDirectory, host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    """Create a Streamable HTTP MCP server backed by `directory`."""

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            try:
                msg = json.loads(raw.decode("utf-8"))
            except ValueError:
                self._send(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}})
                return
            resp = handle_rpc_message(directory, msg)
            if resp is None:
                self.send_response(204)
                self.end_headers()
                return
            self._send(200, resp)

        def _send(self, code: int, body: dict[str, Any]) -> None:
            data = json.dumps(body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    return ThreadingHTTPServer((host, port), Handler)


def serve_stdio(directory: EnterpriseDirectory) -> None:
    """Run the MCP server over stdin/stdout line-delimited JSON-RPC."""
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        msg = json.loads(line)
        resp = handle_rpc_message(directory, msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
