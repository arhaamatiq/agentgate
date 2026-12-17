"""How a qualification combines with AgentGate's own verdict.

AgentGate decides whether a call is allowed at all: inside the agent's
declared task, operations and resources, and free of what the rules and the
judge look for. Tenure decides only, among calls AgentGate allows, whether a
person must approve first. A qualification can remove an approval step; it
can never turn a block into an execution.
"""
from __future__ import annotations

import enum

from ..models import Verdict, VerdictType
from .certify import Tier


class Decision(str, enum.Enum):
    BLOCK = "block"        # not allowed by AgentGate: never runs
    HOLD = "hold"          # allowed, but waits for a person
    EXECUTE = "execute"    # allowed and qualified: runs now


def decide(verdict: Verdict | VerdictType, tier: Tier) -> Decision:
    """Only an explicit ALLOW can run. ESCALATE must already be resolved by
    AgentGate's judge (PolicyEngine.evaluate_full); unresolved, it blocks."""
    action = verdict.action if isinstance(verdict, Verdict) else verdict
    if action is not VerdictType.ALLOW:
        return Decision.BLOCK
    if tier is Tier.AUTONOMOUS:
        return Decision.EXECUTE
    return Decision.HOLD
