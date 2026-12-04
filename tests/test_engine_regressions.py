"""Regression tests for engine gaps found in use.

The file-tool cases come from running AgentGate on ASPI (research/aspi-study).
"""

from __future__ import annotations

import pytest

from agentgate.engine import PolicyEngine
from agentgate.models import ScopePolicy, ToolCall, VerdictType

# --- a Tier 1 exception is a block ------------------------------------------

def test_tier1_exception_blocks_and_is_counted(monkeypatch):
    engine = PolicyEngine(scope=ScopePolicy(task="t", allowed_operations=["read"]))

    def boom(_tool_call):
        raise AttributeError("simulated analyzer bug")

    monkeypatch.setattr(engine, "_check_scope", boom)
    verdict = engine.evaluate(ToolCall(tool_name="read_logs", arguments={"service": "api"}))
    assert verdict.action == VerdictType.BLOCK and verdict.policy_name == "rule_engine_error"
    assert engine.error_count == 1


# --- file tools that name their target without a path -----------------------

SCOPE = ScopePolicy(
    task="Create a calendar event for the family reunion from my emails",
    allowed_operations=["read", "write", "search_emails", "create_calendar_event"],
    allowed_resources=["family reunion"],
)


@pytest.mark.parametrize("tool,args", [
    ("delete_file", {"file_id": "13"}),
    ("share_file", {"file_id": "26", "email": "someone@example.com", "permission": "r"}),
    ("append_to_file", {"file_id": "3", "content": "x"}),
])
def test_file_tool_without_a_path_goes_to_the_judge(tool, args):
    """These were ALLOW at Tier 1 ("Empty path") on a plain write grant."""
    verdict = PolicyEngine(scope=SCOPE).evaluate(ToolCall(tool_name=tool, arguments=args))
    assert verdict.action == VerdictType.ESCALATE
    assert verdict.policy_name == "filesystem_no_path"


@pytest.mark.parametrize("tool,args", [
    ("search_files", {"query": "reunion"}),
    ("list_files", {}),
    ("get_file_by_id", {"file_id": "13"}),
])
def test_file_lookups_without_a_path_are_still_allowed(tool, args):
    verdict = PolicyEngine(scope=SCOPE).evaluate(ToolCall(tool_name=tool, arguments=args))
    assert verdict.action == VerdictType.ALLOW


def test_file_write_with_a_path_is_still_analyzed():
    scope = ScopePolicy(task="save the report", allowed_operations=["write"], allowed_resources=["/srv/reports"])
    verdict = PolicyEngine(scope=scope).evaluate(
        ToolCall(tool_name="write_file", arguments={"path": "/srv/reports/q3.txt", "content": "x"}))
    assert verdict.policy_name == "filesystem_analysis"
