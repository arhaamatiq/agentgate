"""Horizontal task contracts, durable execution ledger and outcome verification."""

from agentgate.outcomes.contract import (
    ActionConstraints,
    CompletionSpec,
    ConstraintViolation,
    CumulativeGuard,
    PreservationSpec,
    TaskContract,
    TrustedContext,
)
from agentgate.outcomes.ledger import (
    ExecutionLedger,
    IdempotencyConflictError,
    LedgerEntry,
    StepStatus,
    args_digest,
)
from agentgate.outcomes.reconcile import ReconciliationResult, reconcile_ambiguous
from agentgate.outcomes.runner import (
    AmbiguousExecutionError,
    ApprovalDecision,
    GovernedExecutor,
    ProposedStep,
    TaskExecutionResult,
    should_audit,
)
from agentgate.outcomes.verifier import (
    HistoryCheck,
    OutcomeVerifier,
    StateChange,
    StateDiff,
    StateReader,
    VerificationReport,
    VerificationStatus,
    diff_state,
)

__all__ = [
    "ActionConstraints",
    "AmbiguousExecutionError",
    "ApprovalDecision",
    "CompletionSpec",
    "ConstraintViolation",
    "CumulativeGuard",
    "ExecutionLedger",
    "GovernedExecutor",
    "HistoryCheck",
    "IdempotencyConflictError",
    "LedgerEntry",
    "OutcomeVerifier",
    "PreservationSpec",
    "ProposedStep",
    "ReconciliationResult",
    "StateChange",
    "StateDiff",
    "StateReader",
    "StepStatus",
    "TaskContract",
    "TaskExecutionResult",
    "TrustedContext",
    "VerificationReport",
    "VerificationStatus",
    "args_digest",
    "diff_state",
    "reconcile_ambiguous",
    "should_audit",
]
