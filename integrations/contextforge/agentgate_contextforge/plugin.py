"""The ContextForge plugin: one AgentGate round trip before each tool call.

ContextForge calls ``tool_pre_invoke`` before it forwards a tool call to the
MCP server that owns the tool. This plugin sends the call to the AgentGate
gateway's ``/v1/check`` and returns its verdict. ALLOW lets the call through.
Everything else stops it: a BLOCK, a gateway that is down, slow or answering
something that is not a verdict, and any error inside this plugin.

The plugin never raises. ContextForge lets a call continue when a plugin with
``on_error: ignore`` raises or times out, so a policy plugin that reports its
failures by raising is only as strict as the operator's settings. Returning a
violation is honoured in every blocking mode.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from pathlib import Path
from typing import Any

import httpx
from cpex.framework import (
    Plugin,
    PluginConfig,
    PluginContext,
    PluginViolation,
    ToolPreInvokePayload,
    ToolPreInvokeResult,
)
from pydantic import BaseModel, Field

logger = logging.getLogger("agentgate_contextforge")

BLOCK_CODE = "AGENTGATE_BLOCK"
UNAVAILABLE_CODE = "AGENTGATE_UNAVAILABLE"


class AgentGateConfig(BaseModel):
    """The ``config:`` block of the plugin entry."""

    gateway_url: str = "http://127.0.0.1:8080"
    # Seconds for the whole round trip. Keep it below ContextForge's
    # plugin_timeout so this plugin, not the framework, handles a slow gateway.
    timeout_seconds: float = Field(default=10.0, gt=0)
    # Name of an environment variable holding the gateway's API key.
    api_key_env: str | None = None
    # Who is calling. By default the user ContextForge authenticated. When a
    # header name is set and present on the request, its value is used
    # instead; only set it if something you trust writes that header.
    agent_header: str | None = None
    session_header: str | None = None
    # Optional JSON file {agent_id: {"task": str, "scope": {...}}}. An agent
    # found here has its task and scope sent with each check, as the Python
    # SDK does. Otherwise the gateway uses the agent's entry in its own policy
    # file.
    agents_file: str | None = None
    # ContextForge names a federated tool "<gateway>-<tool>". AgentGate's
    # rules read the tool's own name, so the original name is used when
    # ContextForge provides it.
    use_original_tool_name: bool = True


class AgentGatePlugin(Plugin):
    """Asks the AgentGate gateway before every tool call and enforces the answer."""

    def __init__(self, config: PluginConfig) -> None:
        super().__init__(config)
        # A plugin whose constructor raises is skipped by ContextForge unless
        # fail_on_plugin_error is set, and the gateway then runs without it.
        # So a bad configuration is kept and every call is refused instead.
        self._broken: str | None = None
        self._agents: dict[str, dict[str, Any]] = {}
        self._client: httpx.AsyncClient | None = None
        try:
            self.cfg = AgentGateConfig.model_validate(self._config.config or {})
            if self.cfg.agents_file:
                self._agents = json.loads(Path(self.cfg.agents_file).read_text())
            headers = {}
            if self.cfg.api_key_env and os.environ.get(self.cfg.api_key_env):
                headers["Authorization"] = f"Bearer {os.environ[self.cfg.api_key_env]}"
            self._url = self.cfg.gateway_url.rstrip("/") + "/v1/check"
            self._headers = headers
        except Exception as e:  # noqa: BLE001
            self.cfg = AgentGateConfig()
            self._broken = f"{type(e).__name__}: {e}"
            logger.error("AgentGate plugin misconfigured, refusing every tool call: %s", self._broken)

    async def shutdown(self) -> None:
        if self._client is not None:
            await self._client.aclose()

    def _http(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=self.cfg.timeout_seconds, headers=self._headers)
        return self._client

    @staticmethod
    def _header(payload: ToolPreInvokePayload, name: str | None) -> str | None:
        if not name or payload.headers is None:
            return None
        headers = getattr(payload.headers, "root", payload.headers)
        try:
            for key, value in dict(headers).items():
                if key.lower() == name.lower() and value:
                    return str(value)
        except Exception:  # noqa: BLE001
            return None
        return None

    def _tool_name(self, payload: ToolPreInvokePayload, context: PluginContext) -> str:
        if self.cfg.use_original_tool_name:
            tool = (context.global_context.metadata or {}).get("tool")
            original = getattr(tool, "original_name", None)
            if original is None and isinstance(tool, dict):
                original = tool.get("original_name")
            if original:
                return str(original)
        return payload.name

    def _body(self, payload: ToolPreInvokePayload, context: PluginContext) -> dict[str, Any]:
        g = context.global_context
        user = g.user
        if isinstance(user, dict):
            user = user.get("email") or user.get("sub")
        agent = self._header(payload, self.cfg.agent_header) or user or "anonymous"
        session = self._header(payload, self.cfg.session_header) or f"{agent}:{g.server_id or 'contextforge'}"
        body: dict[str, Any] = {
            "agent_id": str(agent),
            "session_id": str(session),
            "task": "",
            "tool_name": self._tool_name(payload, context),
            "arguments": payload.args or {},
        }
        entry = self._agents.get(str(agent))
        if entry:
            body["task"] = entry.get("task", "")
            if entry.get("scope") is not None:
                body["scope"] = entry["scope"]
        return body

    @staticmethod
    def _deny(code: str, reason: str, description: str, details: dict[str, Any]) -> ToolPreInvokeResult:
        return ToolPreInvokeResult(
            continue_processing=False,
            violation=PluginViolation(reason=reason, description=description, code=code, details=details),
        )

    async def tool_pre_invoke(
        self, payload: ToolPreInvokePayload, context: PluginContext
    ) -> ToolPreInvokeResult:
        started = time.perf_counter()
        try:
            if self._broken:
                return self._deny(
                    UNAVAILABLE_CODE, "agentgate:misconfigured", "AgentGate plugin is misconfigured", {}
                )
            body = self._body(payload, context)
            # wait_for bounds the whole round trip; httpx's own timeout only
            # bounds each phase of it.
            response = await asyncio.wait_for(
                self._http().post(self._url, json=body), timeout=self.cfg.timeout_seconds
            )
            answer = response.json()
            if (
                response.status_code != 200
                or not isinstance(answer, dict)
                or answer.get("verdict") not in ("allow", "block")
            ):
                raise ValueError(f"unexpected gateway response (HTTP {response.status_code})")
        except BaseException as e:  # noqa: BLE001
            if isinstance(e, (KeyboardInterrupt, SystemExit, asyncio.CancelledError)):
                raise
            logger.error("AgentGate gave no verdict, refusing the call: %s: %s", type(e).__name__, e)
            return self._deny(
                UNAVAILABLE_CODE,
                "agentgate:no_verdict",
                "AgentGate gave no verdict, so the call was refused",
                {"error": type(e).__name__},
            )

        details = {
            "decision_id": answer.get("decision_id"),
            "policy": answer.get("policy"),
            "tier": answer.get("tier"),
            "agent_id": body["agent_id"],
            "tool_name": body["tool_name"],
            "check_ms": round((time.perf_counter() - started) * 1000, 3),
        }
        if answer["verdict"] == "allow":
            return ToolPreInvokeResult(continue_processing=True, metadata={"agentgate": details})
        return self._deny(
            BLOCK_CODE,
            f"agentgate:{answer.get('policy') or 'blocked'}",
            str(answer.get("reasoning", "")),
            details,
        )
