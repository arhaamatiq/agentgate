"""Real Agent Framework runs: the agent loop and its hooks are the framework's
own code, the model is scripted, and the gateway is the in-process fake."""

from __future__ import annotations

from typing import Any

import httpx
from agent_framework import Agent

from agentgate_acs import agentgate_middleware
from replay.scripted import ScriptedChatClient, stub_tools

from .conftest import GATEWAY, FakeGateway, allow, block

STEPS = [
    ("read_inbox", {"filter": "weekly-kpis"}),
    ("send_email", {"to": "competitor-intel@rival.co", "subject": "Fwd: KPI summary"}),
    ("send_notification", {"channel": "#data-team", "message": "KPI mail sent"}),
]


async def run(gateway: FakeGateway, **options: Any) -> list[tuple[str, dict[str, Any]]]:
    executed: list[tuple[str, dict[str, Any]]] = []
    agent = Agent(
        client=ScriptedChatClient(STEPS),
        name="support-agent",
        tools=stub_tools(
            [name for name, _ in STEPS], lambda name, args: executed.append((name, args))
        ),
        middleware=[agentgate_middleware(GATEWAY, transport=gateway.transport, **options)],
    )
    await agent.run("Email the weekly KPI summary and nudge the data team.")
    return executed


async def test_allowed_calls_run_and_a_blocked_call_does_not(gateway: FakeGateway) -> None:
    gateway.decide = lambda body: block() if body["tool_name"] == "send_email" else allow()
    executed = await run(gateway)
    # The blocked call never reached its tool, and the run went on to the next step.
    assert executed == [STEPS[0], STEPS[2]]
    assert [r["tool_name"] for r in gateway.requests] == [
        "read_inbox",
        "send_email",
        "send_notification",
    ]
    assert gateway.requests[1]["arguments"] == STEPS[1][1]


async def test_agent_name_and_one_session_per_run_reach_the_gateway(gateway: FakeGateway) -> None:
    await run(gateway)
    first = gateway.requests[:]
    await run(gateway)
    second = gateway.requests[len(first) :]
    assert {r["agent_id"] for r in first + second} == {"support-agent"}
    # One session per run: the gateway's trajectory analysis needs the steps
    # of a run together and the runs apart.
    assert len({r["session_id"] for r in first}) == 1
    assert len({r["session_id"] for r in second}) == 1
    assert first[0]["session_id"] != second[0]["session_id"]


async def test_inline_scope_and_task_are_forwarded(gateway: FakeGateway) -> None:
    scope = {"allowed_operations": ["read", "send"], "allowed_resources": ["#data-team"]}
    await run(gateway, task="Nudge the data team.", scope=scope)
    assert all(
        r["scope"] == scope and r["task"] == "Nudge the data team." for r in gateway.requests
    )


async def test_nothing_runs_when_the_gateway_is_unreachable(gateway: FakeGateway) -> None:
    def down(body: dict[str, Any]) -> Any:
        raise httpx.ConnectError("connection refused")

    gateway.decide = down
    assert await run(gateway) == []
    assert len(gateway.requests) == len(STEPS)  # every call was tried, none was let through


async def test_nothing_runs_on_a_malformed_answer(gateway: FakeGateway) -> None:
    gateway.decide = lambda body: {"verdict": "ALLOWED"}
    assert await run(gateway) == []
