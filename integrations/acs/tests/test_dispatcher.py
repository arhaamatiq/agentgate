"""The dispatcher alone, and the dispatcher behind the real ACS runtime."""

from __future__ import annotations

from typing import Any

import httpx
import pytest
from agent_control_spec import ActivatedPolicy, validate_manifest
from agent_hooks import AgentContextBuilder, Decision

from agentgate_acs import MANIFEST, AgentGateDispatcher, GatewayUnavailable, agentgate_interceptor

from .conftest import GATEWAY, FakeGateway, allow, block


def invocation(
    point: str = "pre_tool_call",
    *,
    name: str | None = "reporting-agent",
    arguments: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """The policy invocation the ACS runtime hands a custom dispatcher."""
    arguments = {"query": "SELECT 1"} if arguments is None else arguments
    agent = {"id": "agent-7f3a", "framework": "agent-framework"}
    if name:
        agent["name"] = name
    snapshot = {
        "interception_point": point,
        "agent": agent,
        "session": {"id": "session-1"},
        "target": arguments,
        "tool_call": {"id": "call-1", "name": "execute_sql", "args": arguments},
    }
    return {
        "type": "custom",
        "adapter": "agentgate",
        "input": {
            "intervention_point": point,
            "policy_target": {"kind": "tool_args", "path": "$.tool_call.args", "value": arguments},
            "snapshot": snapshot,
            "annotations": {},
            "tool": None,
        },
    }


def dispatcher(gateway: FakeGateway, **options: Any) -> AgentGateDispatcher:
    return AgentGateDispatcher(GATEWAY, transport=gateway.transport, **options)


def test_allow_becomes_allow_with_the_audit_record_as_evidence(gateway: FakeGateway) -> None:
    assert dispatcher(gateway).evaluate(invocation()) == {
        "decision": "allow",
        "evidence": {"artefact": "urn:agentgate:decision:0193-allow"},
    }


def test_block_becomes_deny_with_the_deciding_check(gateway: FakeGateway) -> None:
    gateway.decide = lambda body: block("sql_destructive", "DROP is destructive")
    assert dispatcher(gateway).evaluate(invocation()) == {
        "decision": "deny",
        "reason": "agentgate:sql_destructive",
        "message": "DROP is destructive",
        "evidence": {"artefact": "urn:agentgate:decision:0193-block"},
    }


def test_request_takes_identity_from_the_hook_context(gateway: FakeGateway) -> None:
    dispatcher(gateway).evaluate(invocation(arguments={"query": "SELECT 2"}))
    assert gateway.requests == [
        {
            "agent_id": "reporting-agent",
            "session_id": "session-1",
            "task": "",
            "tool_name": "execute_sql",
            "arguments": {"query": "SELECT 2"},
        }
    ]


def test_unnamed_agent_is_known_by_its_id(gateway: FakeGateway) -> None:
    dispatcher(gateway).evaluate(invocation(name=None))
    assert gateway.requests[0]["agent_id"] == "agent-7f3a"


def test_explicit_identity_task_and_scope_win(gateway: FakeGateway) -> None:
    scope = {
        "task": "weekly report",
        "allowed_operations": ["read"],
        "allowed_resources": ["sales"],
    }
    dispatcher(gateway, agent_id="a1", session_id="s1", task="weekly report", scope=scope).evaluate(
        invocation()
    )
    assert gateway.requests[0] == {
        "agent_id": "a1",
        "session_id": "s1",
        "task": "weekly report",
        "scope": scope,
        "tool_name": "execute_sql",
        "arguments": {"query": "SELECT 1"},
    }


def test_api_key_is_sent_as_a_bearer_token(gateway: FakeGateway) -> None:
    dispatcher(gateway, api_key="k-123").evaluate(invocation())
    assert gateway.headers[0]["authorization"] == "Bearer k-123"


def _unreachable(body: dict[str, Any]) -> Any:
    raise httpx.ConnectError("connection refused")


@pytest.mark.parametrize(
    "answer",
    [
        _unreachable,
        lambda body: httpx.Response(
            500, json=allow()
        ),  # an allow on a failed request is not an allow
        lambda body: httpx.Response(200, text="<html>bad gateway</html>"),
        lambda body: httpx.Response(200, json=["allow"]),
        lambda body: {"verdict": "maybe"},
        lambda body: {"reasoning": "no verdict at all"},
    ],
    ids=["unreachable", "http-500", "not-json", "not-an-object", "unknown-verdict", "no-verdict"],
)
def test_no_usable_verdict_raises(gateway: FakeGateway, answer: Any) -> None:
    gateway.decide = answer
    with pytest.raises(GatewayUnavailable):
        dispatcher(gateway).evaluate(invocation())


def test_only_the_point_before_a_tool_call_is_decided(gateway: FakeGateway) -> None:
    with pytest.raises(GatewayUnavailable):
        dispatcher(gateway).evaluate(invocation("post_tool_call"))
    assert gateway.requests == []


# ---- behind the ACS runtime ---------------------------------------------------


def context(point: str = "pre_tool_call") -> dict[str, Any]:
    builder = AgentContextBuilder(
        agent_id="agent-7f3a",
        framework="test",
        session_id="session-1",
        agent_name="reporting-agent",
    )
    if point == "pre_tool_call":
        return builder.pre_tool_call(
            call_id="call-1", name="execute_sql", args={"query": "SELECT 1"}
        )
    return builder.input(content="hello")


def test_manifest_is_valid_and_binds_one_point(gateway: FakeGateway) -> None:
    with open(MANIFEST) as f:
        validate_manifest(f.read())
    policy = ActivatedPolicy(MANIFEST, policy_dispatcher=dispatcher(gateway))
    assert policy.intervention_points == ("pre_tool_call",)


def test_runtime_returns_the_gateways_verdict(gateway: FakeGateway) -> None:
    policy = ActivatedPolicy(MANIFEST, policy_dispatcher=dispatcher(gateway))
    allowed = policy.evaluate("pre_tool_call", context())
    assert allowed.decision is Decision.ALLOW
    assert allowed.evidence.artefact == "urn:agentgate:decision:0193-allow"

    gateway.decide = lambda body: block()
    denied = policy.evaluate("pre_tool_call", context())
    assert denied.decision is Decision.DENY
    assert denied.reason == "agentgate:scope_resource"
    assert denied.message == "Recipient is outside the scope"


def test_runtime_fails_closed_when_the_gateway_is_down(gateway: FakeGateway) -> None:
    gateway.decide = _unreachable
    policy = ActivatedPolicy(MANIFEST, policy_dispatcher=dispatcher(gateway))
    verdict = policy.evaluate("pre_tool_call", context())
    assert verdict.decision is Decision.DENY
    assert verdict.reason == "runtime_error:policy_invocation_failed"


async def test_interceptor_governs_tool_calls_and_passes_other_points(gateway: FakeGateway) -> None:
    gateway.decide = lambda body: block()
    async with agentgate_interceptor(GATEWAY, transport=gateway.transport) as interceptor:
        assert (await interceptor.intercept(context())).decision is Decision.DENY
        other = await interceptor.intercept(context("input"))
        assert other.decision is Decision.ALLOW
    assert len(gateway.requests) == 1  # the input point never reached the gateway
