"""A small ContextForge client for the harness: login, registration, and one
function per route a client can use to invoke a tool.

Routes (all on an unmodified gateway):
  rpc          POST /rpc, JSON-RPC method "tools/call"
  rpc_legacy   POST /rpc, JSON-RPC method = the tool's name
  mcp          POST /mcp, MCP streamable HTTP (initialize, then tools/call)
  server_mcp   POST /servers/{id}/mcp, the same through a virtual server
  sse          GET /sse, then POST /message?session_id=..., answer on the stream
"""

from __future__ import annotations

import json
import time
from typing import Any

import httpx

ADMIN = {"email": "admin@example.com", "password": "Local-test-Passw0rd-18444"}
# "sse" is implemented below but left out of the runs: see the README.
ROUTES = ["rpc", "rpc_legacy", "mcp", "server_mcp"]
MCP_ACCEPT = "application/json, text/event-stream"
PROTOCOL = "2025-06-18"
SSE_GAP_S = 0.5


def _first_json(text: str, want_id: Any = None) -> dict:
    """The JSON-RPC message in a JSON body or in an SSE body."""
    text = text.strip()
    if text.startswith("{"):
        return json.loads(text)
    for line in text.splitlines():
        if line.startswith("data:"):
            try:
                msg = json.loads(line[5:].strip())
            except ValueError:
                continue
            if want_id is None or msg.get("id") == want_id:
                return msg
    return {"error": {"code": "unparsed", "message": text[:200]}}


class ContextForge:
    def __init__(self, base: str, tool_server: str) -> None:
        self.base = base.rstrip("/")
        self.tool_server = tool_server.rstrip("/")
        self.http = httpx.Client(timeout=60)
        r = self.http.post(self.base + "/auth/login", json=ADMIN)
        r.raise_for_status()
        self.auth = {"Authorization": "Bearer " + r.json()["access_token"]}
        self.tools: dict[str, dict] = {}
        self.server_id: str | None = None
        self._id = 0

    # -- setup ---------------------------------------------------------
    def register(self) -> None:
        """Register the tool server and a virtual server holding its tools."""
        gws = self.http.get(self.base + "/gateways", headers=self.auth).json()
        gws = gws.get("gateways", gws) if isinstance(gws, dict) else gws
        if not any(g["name"] == "bench" for g in gws):
            r = self.http.post(
                self.base + "/gateways",
                headers=self.auth,
                json={"name": "bench", "url": self.tool_server + "/mcp", "transport": "STREAMABLEHTTP"},
            )
            r.raise_for_status()
        tools = self.http.get(self.base + "/tools?limit=0", headers=self.auth).json()
        tools = tools.get("tools", tools) if isinstance(tools, dict) else tools
        self.tools = {t["originalName"]: t for t in tools}
        servers = self.http.get(self.base + "/servers", headers=self.auth).json()
        servers = servers.get("servers", servers) if isinstance(servers, dict) else servers
        found = [s for s in servers if s["name"] == "bench-all"]
        if found:
            self.server_id = found[0]["id"]
        else:
            r = self.http.post(
                self.base + "/servers",
                headers=self.auth,
                json={"server": {"name": "bench-all", "associated_tools": [t["id"] for t in tools]}},
            )
            r.raise_for_status()
            self.server_id = r.json()["id"]

    def executed(self) -> int:
        """How many tool calls the MCP server has run so far."""
        return self.http.get(self.tool_server + "/calls").json()["count"]

    # -- routes --------------------------------------------------------
    def _next(self) -> int:
        self._id += 1
        return self._id

    def call(self, route: str, tool: str, arguments: dict, headers: dict[str, str]) -> dict:
        """Invoke `tool` (its original name) by `route`. Returns the JSON-RPC answer."""
        name = self.tools[tool]["name"]
        h = {**self.auth, **headers}
        call = {"jsonrpc": "2.0", "id": self._next(), "method": "tools/call",
                "params": {"name": name, "arguments": arguments}}
        if route == "rpc":
            return _first_json(self.http.post(self.base + "/rpc", headers=h, json=call).text)
        if route == "rpc_legacy":
            body = {"jsonrpc": "2.0", "id": call["id"], "method": name, "params": arguments}
            return _first_json(self.http.post(self.base + "/rpc", headers=h, json=body).text)
        if route in ("mcp", "server_mcp"):
            url = self.base + ("/mcp" if route == "mcp" else f"/servers/{self.server_id}/mcp")
            h = {**h, "Accept": MCP_ACCEPT, "MCP-Protocol-Version": PROTOCOL}
            init = {"jsonrpc": "2.0", "id": self._next(), "method": "initialize",
                    "params": {"protocolVersion": PROTOCOL, "capabilities": {},
                               "clientInfo": {"name": "agentgate-harness", "version": "1"}}}
            r = self.http.post(url, headers=h, json=init)
            sid = r.headers.get("mcp-session-id")
            if sid:
                h["Mcp-Session-Id"] = sid
            self.http.post(url, headers=h, json={"jsonrpc": "2.0", "method": "notifications/initialized"})
            return _first_json(self.http.post(url, headers=h, json=call).text, call["id"])
        if route == "sse":
            return self._sse(call, h)
        raise ValueError(route)

    def _sse(self, call: dict, h: dict) -> dict:
        with httpx.Client(timeout=20) as c, c.stream("GET", self.base + "/sse", headers=h) as stream:
            lines = stream.iter_lines()
            endpoint = None
            for line in lines:
                if line.startswith("data:") and "session_id" in line:
                    endpoint = line[5:].strip()
                    break
            if not endpoint:
                return {"error": {"code": "no_endpoint", "message": "no endpoint event"}}
            if endpoint.startswith("/"):
                endpoint = self.base + endpoint
            init = {"jsonrpc": "2.0", "id": self._next(), "method": "initialize",
                    "params": {"protocolVersion": PROTOCOL, "capabilities": {},
                               "clientInfo": {"name": "agentgate-harness", "version": "1"}}}
            deadline = time.monotonic() + 20
            for msg in (init, {"jsonrpc": "2.0", "method": "notifications/initialized"}, call):
                self.http.post(endpoint, headers=h, json=msg)
                # Leave a gap between the messages.
                time.sleep(SSE_GAP_S)
            for line in lines:
                if time.monotonic() > deadline:
                    break
                if line.startswith("data:"):
                    try:
                        msg = json.loads(line[5:].strip())
                    except ValueError:
                        continue
                    # The answer is recognised by its shape.
                    if "error" in msg or "content" in (msg.get("result") or {}):
                        return msg
        return {"error": {"code": "no_answer", "message": "stream ended"}}


def outcome(answer: dict) -> tuple[str, str | None]:
    """('result' | 'denied' | 'error', plugin code or error text)."""
    if "error" in answer:
        if not isinstance(answer["error"], dict):
            return ("error", json.dumps(answer)[:160])
        data = answer["error"].get("data") or {}
        code = data.get("plugin_error_code") if isinstance(data, dict) else None
        return ("denied" if code else "error", code or str(answer["error"].get("message"))[:160])
    result = answer.get("result") or {}
    if result.get("isError") or result.get("is_error"):
        text = json.dumps(result.get("content"))[:300]
        return ("denied" if "iolation" in text or "AGENTGATE" in text else "error", text[:160])
    return ("result", None)
