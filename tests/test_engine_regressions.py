"""Regression tests for engine gaps found in use."""

from __future__ import annotations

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
