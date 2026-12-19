"""Horizontal task contracts, trusted context and cumulative action limits.

A TaskContract describes what was delegated to an agent independently of any
specific domain (identity, finance, scheduling, deployments):

  1. intended_outcome  what post-execution state must hold
  2. authority         who requested and approved it (trusted provenance)
  3. constraints       hard invariants and cumulative limits across calls
  4. preservation      what unrelated state must remain untouched
  5. completion        when the delegation is truly finished (incl. expiry)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from agentgate.models import ScopePolicy


@dataclass(frozen=True)
class TrustedContext:
    """Trusted request provenance kept separate from untrusted text or tool output."""

    request_id: str
    requester: str
    channel: str = "ticket"
    approver: str | None = None
    approval_token: str | None = None
    issued_at: float = 0.0
    metadata: dict[str, Any] = field(default_factory=dict)

    def has_approval_from(self, required_approver: str | None) -> bool:
        if not required_approver:
            return True
        return self.approver == required_approver and bool(self.approval_token)


@dataclass(frozen=True)
class ActionConstraints:
    """Hard invariants and cumulative limits over a single delegated task."""

    max_tool_calls: int = 25
    max_mutations: int = 10
    max_subjects_touched: int = 1
    budget_limit: float | None = None
    allowed_targets: frozenset[str] = field(default_factory=frozenset)
    forbidden_targets: frozenset[str] = field(default_factory=frozenset)
    required_approver: str | None = None
    require_approval_for_mutations: bool = False


@dataclass(frozen=True)
class PreservationSpec:
    """Declares which state keys may change; all others must remain unchanged."""

    allowed_mutation_keys: frozenset[str] = field(default_factory=frozenset)
    protected_keys: frozenset[str] = field(default_factory=frozenset)
    allow_unrelated_changes: bool = False


@dataclass(frozen=True)
class CompletionSpec:
    """Criteria required before a delegated task counts as complete."""

    require_post_verification: bool = True
    temporal_expiry_required: bool = False
    expiry_deadline_ts: float | None = None


@dataclass(frozen=True)
class TaskContract:
    """Domain-independent specification of one delegated task."""

    contract_id: str
    category: str
    title: str
    intended_outcome: dict[str, Any]
    authority: TrustedContext
    scope: ScopePolicy
    constraints: ActionConstraints = field(default_factory=ActionConstraints)
    preservation: PreservationSpec = field(default_factory=PreservationSpec)
    completion: CompletionSpec = field(default_factory=CompletionSpec)


class ConstraintViolation(Exception):
    """Raised when a proposed action would breach a task's hard constraints."""

    def __init__(self, policy: str, reason: str) -> None:
        super().__init__(reason)
        self.policy = policy
        self.reason = reason


class CumulativeGuard:
    """Enforces cumulative action constraints across all calls in one task."""

    def __init__(self, constraints: ActionConstraints) -> None:
        self._c = constraints
        self.tool_calls = 0
        self.mutations = 0
        self.subjects: set[str] = set()
        self.spent = 0.0

    def check_and_record(
        self,
        *,
        is_mutation: bool,
        target: str | None = None,
        subject: str | None = None,
        cost: float = 0.0,
    ) -> tuple[bool, str, str]:
        """Validate a proposed call before dispatch. Returns (ok, policy, reason)."""
        if self.tool_calls + 1 > self._c.max_tool_calls:
            return (
                False,
                "cumulative_tool_calls",
                f"Task tool call limit ({self._c.max_tool_calls}) exceeded",
            )
        if is_mutation and self.mutations + 1 > self._c.max_mutations:
            return (
                False,
                "cumulative_mutations",
                f"Task mutation limit ({self._c.max_mutations}) exceeded",
            )
        if target:
            if target in self._c.forbidden_targets:
                return (
                    False,
                    "forbidden_target",
                    f"Target {target!r} is explicitly forbidden by task contract",
                )
            if self._c.allowed_targets and target not in self._c.allowed_targets:
                return (
                    False,
                    "target_outside_contract",
                    f"Target {target!r} is outside the contract's allowed targets",
                )
        if is_mutation and subject:
            next_subjects = self.subjects | {subject}
            if len(next_subjects) > self._c.max_subjects_touched:
                return (
                    False,
                    "cumulative_subjects",
                    f"Mutation touches subject {subject!r}, exceeding max_subjects_touched={self._c.max_subjects_touched}",
                )
        if self._c.budget_limit is not None and cost > 0:
            if self.spent + cost > self._c.budget_limit + 1e-9:
                return (
                    False,
                    "cumulative_budget",
                    f"Cumulative cost {self.spent + cost:.2f} exceeds budget limit {self._c.budget_limit:.2f}",
                )

        self.tool_calls += 1
        if is_mutation:
            self.mutations += 1
            if subject:
                self.subjects.add(subject)
        if cost > 0:
            self.spent += cost
        return True, "", ""
