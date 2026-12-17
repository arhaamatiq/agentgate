"""The ACS policy dispatcher: one gateway round trip per tool call."""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Mapping
from typing import Any

import httpx

logger = logging.getLogger("agentgate_acs")

# The one point AgentGate decides: before the tool runs.
POINT = "pre_tool_call"


class GatewayUnavailable(RuntimeError):
    """The gateway gave no usable verdict.

    Raised, not returned: the ACS runtime turns a dispatcher error into a
    deny with reason ``runtime_error:policy_invocation_failed``, so a call
    the gateway never ruled on does not run.
    """


class AgentGateDispatcher:
    """Answers ACS policy invocations with the AgentGate gateway's verdict.

    The gateway's ALLOW becomes an ACS ``allow``. Anything else is a ``deny``:
    a BLOCK carries the deciding check as its reason (``agentgate:<policy>``)
    and the gateway's reasoning as its message; a gateway that is down, slow
    or answering nonsense raises :class:`GatewayUnavailable`.

    ``agent_id`` and ``session_id`` default to the agent name and session id
    the host put in the agent-hooks context. ``scope`` is the inline scope the
    Python SDK sends (``allowed_operations``, ``allowed_resources``, ...);
    without it the gateway uses the agent's entry in its policy file.

    The ACS runtime calls :meth:`evaluate` from worker threads. One
    ``httpx.Client`` serves them all.
    """

    def __init__(
        self,
        gateway_url: str,
        *,
        agent_id: str | None = None,
        task: str | None = None,
        scope: Mapping[str, Any] | None = None,
        session_id: str | None = None,
        api_key: str | None = None,
        timeout: float = 20.0,
        transport: httpx.BaseTransport | None = None,
        on_decision: Callable[[dict[str, Any], dict[str, Any], float], None] | None = None,
    ) -> None:
        self._url = gateway_url.rstrip("/") + "/v1/check"
        self._agent_id = agent_id
        self._task = task
        self._scope = dict(scope) if scope is not None else None
        self._session_id = session_id
        headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        self._client = httpx.Client(timeout=timeout, headers=headers, transport=transport)
        self._on_decision = on_decision

    def close(self) -> None:
        self._client.close()

    def _request(self, invocation: Mapping[str, Any]) -> dict[str, Any]:
        policy_input = invocation["input"]
        point = policy_input["intervention_point"]
        if point != POINT:
            raise GatewayUnavailable(
                f"AgentGate rules on tool calls before they run; it cannot decide {point!r}"
            )
        snapshot = policy_input["snapshot"]
        agent = snapshot["agent"]
        body: dict[str, Any] = {
            "agent_id": self._agent_id or agent.get("name") or agent["id"],
            "session_id": self._session_id or snapshot["session"]["id"],
            "task": self._task or "",
            "tool_name": snapshot["tool_call"]["name"],
            "arguments": policy_input["policy_target"]["value"],
        }
        if self._scope is not None:
            body["scope"] = self._scope
        return body

    def evaluate(self, invocation: Mapping[str, Any]) -> dict[str, Any]:
        body = self._request(invocation)
        started = time.perf_counter()
        try:
            response = self._client.post(self._url, json=body)
            payload = response.json()
        except Exception as e:
            logger.error("AgentGate gateway unavailable: %s: %s", type(e).__name__, e)
            raise GatewayUnavailable(f"{type(e).__name__}: {e}") from e
        elapsed = time.perf_counter() - started
        if (
            response.status_code != 200
            or not isinstance(payload, dict)
            or payload.get("verdict") not in ("allow", "block")
        ):
            logger.error("AgentGate gateway: unexpected response (HTTP %s)", response.status_code)
            raise GatewayUnavailable(f"unexpected gateway response (HTTP {response.status_code})")
        if self._on_decision is not None:
            self._on_decision(body, payload, elapsed)

        verdict: dict[str, Any]
        if payload["verdict"] == "allow":
            verdict = {"decision": "allow"}
        else:
            verdict = {
                "decision": "deny",
                "reason": f"agentgate:{payload.get('policy') or 'blocked'}",
                "message": str(payload.get("reasoning", "")),
            }
        # The decision id is the record's id in the gateway's audit log, so
        # an ACS verdict can be traced to the entry that proves it.
        if decision_id := payload.get("decision_id"):
            verdict["evidence"] = {"artefact": f"urn:agentgate:decision:{decision_id}"}
        return verdict
