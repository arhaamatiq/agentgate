"""AgentGate as an Agent Control Specification (ACS) policy.

ACS is Microsoft's policy runtime behind the agent-hooks interceptor
contract. This package binds its ``pre_tool_call`` point to an AgentGate
gateway, so any agent-hooks host enforces the gateway's verdicts, and gives
Microsoft Agent Framework a one-line install:

    from agent_framework import Agent
    from agentgate_acs import agentgate_middleware

    agent = Agent(
        client=client,
        name="research-agent",
        tools=[...],
        middleware=[agentgate_middleware("http://localhost:8080")],
    )

Fail-closed: a tool call runs only on the gateway's explicit ALLOW. A BLOCK,
a timeout, an unreachable gateway and a malformed answer all deny it.
"""

from __future__ import annotations

from importlib import resources
from typing import Any

from agent_control_spec import ActivatedPolicy, AsyncAcsInterceptor, Saturation, Scope

from agentgate_acs.dispatcher import AgentGateDispatcher, GatewayUnavailable

__version__ = "0.1.0"
__all__ = [
    "AgentGateDispatcher",
    "GatewayUnavailable",
    "MANIFEST",
    "agentgate_interceptor",
    "agentgate_middleware",
    "__version__",
]

#: The ACS manifest that binds ``pre_tool_call`` to the AgentGate policy.
MANIFEST = str(resources.files("agentgate_acs") / "manifest.yaml")

# The hooks layer gives each interceptor this long. It has to outlast the
# gateway request, or a slow judge would surface as a host error (which halts
# the whole run) instead of a denied call.
_HOOK_MARGIN = 2.0


def agentgate_interceptor(
    gateway_url: str, *, timeout: float = 20.0, **options: Any
) -> AsyncAcsInterceptor:
    """An agent-hooks interceptor that enforces the gateway's verdicts.

    ``options`` go to :class:`AgentGateDispatcher` (``agent_id``, ``task``,
    ``scope``, ``session_id``, ``api_key``). Register the result with any
    agent-hooks ``InterceptionEmitter`` whose timeout is at least ``timeout``.

    Only ``pre_tool_call`` is governed. The other points pass
    (``Scope.BOUND_POINTS_ONLY``): under ACS's strict scope a manifest that
    binds one point denies the seven it does not bind, model calls included.
    Parallel tool calls beyond the worker pool wait for a slot; they are not
    denied for arriving together.
    """
    dispatcher = AgentGateDispatcher(gateway_url, timeout=timeout, **options)
    policy = ActivatedPolicy(MANIFEST, policy_dispatcher=dispatcher)
    return AsyncAcsInterceptor(
        policy,
        "agentgate",
        scope=Scope.BOUND_POINTS_ONLY,
        on_saturation=Saturation.WAIT,
        admission_timeout=timeout,
    )


def agentgate_middleware(gateway_url: str, *, timeout: float = 20.0, **options: Any) -> Any:
    """Microsoft Agent Framework middleware that enforces the gateway's verdicts.

    Pass it first in ``Agent(middleware=[...])``. Every tool the agent calls
    is checked before it runs; a denied call is not executed and the model
    receives a tool error, so the run continues.

    Needs ``agent-framework-core`` (the ``agent-framework`` extra).
    """
    from agent_framework import create_agent_hooks_middleware

    interceptor = agentgate_interceptor(gateway_url, timeout=timeout, **options)
    return create_agent_hooks_middleware({"agentgate": interceptor}, timeout=timeout + _HOOK_MARGIN)
