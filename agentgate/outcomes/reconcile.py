"""Reconciliation after ambiguous downstream tool outcomes.

When a network drop or timeout occurs after a write was dispatched, the caller
does not know whether the downstream system committed the change. Blindly
retrying a non-idempotent write can duplicate effects; blindly failing leaves
half-applied state. Reconciliation reads authoritative state first and decides
whether the intended effect already landed.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from agentgate.outcomes.ledger import ExecutionLedger, LedgerEntry, StepStatus
from agentgate.outcomes.verifier import StateReader


@dataclass(frozen=True)
class ReconciliationResult:
    entry_id: str
    already_committed: bool
    reconciled: bool
    action_taken: str  # confirmed_commit | retried | escalated
    detail: str


EffectCheck = Callable[[LedgerEntry, dict[str, Any]], bool]
RetryFn = Callable[[LedgerEntry], dict[str, Any]]


def reconcile_ambiguous(
    ledger: ExecutionLedger,
    entry: LedgerEntry,
    state_reader: StateReader,
    *,
    effect_present: EffectCheck,
    retry_fn: RetryFn | None = None,
) -> ReconciliationResult:
    """Resolve an AMBIGUOUS step by reading authoritative state before acting."""
    if entry.status is not StepStatus.AMBIGUOUS:
        return ReconciliationResult(
            entry_id=entry.entry_id,
            already_committed=entry.status in (StepStatus.COMMITTED, StepStatus.RECONCILED),
            reconciled=True,
            action_taken="none",
            detail=f"step already in terminal state {entry.status.value}",
        )

    snapshot = state_reader.snapshot()
    if effect_present(entry, snapshot):
        ledger.update_status(
            entry.entry_id,
            StepStatus.RECONCILED,
            result={"reconciled": "confirmed_in_state"},
            error="",
        )
        return ReconciliationResult(
            entry_id=entry.entry_id,
            already_committed=True,
            reconciled=True,
            action_taken="confirmed_commit",
            detail="authoritative state shows the write committed before the connection dropped; suppressed duplicate retry",
        )

    if retry_fn is None:
        return ReconciliationResult(
            entry_id=entry.entry_id,
            already_committed=False,
            reconciled=False,
            action_taken="escalated",
            detail="write did not appear in authoritative state and no safe retry handler is available",
        )

    try:
        res = retry_fn(entry)
    except Exception as exc:
        ledger.update_status(entry.entry_id, StepStatus.FAILED, error=f"reconcile retry failed: {exc}")
        return ReconciliationResult(
            entry_id=entry.entry_id,
            already_committed=False,
            reconciled=False,
            action_taken="escalated",
            detail=f"retry after absence check failed: {exc}",
        )

    post_snapshot = state_reader.snapshot()
    if effect_present(entry, post_snapshot):
        ledger.update_status(entry.entry_id, StepStatus.RECONCILED, result=res, error="")
        return ReconciliationResult(
            entry_id=entry.entry_id,
            already_committed=False,
            reconciled=True,
            action_taken="retried",
            detail="authoritative state confirmed absent; retried once and verified commit",
        )

    ledger.update_status(entry.entry_id, StepStatus.AMBIGUOUS, error="effect still absent after retry")
    return ReconciliationResult(
        entry_id=entry.entry_id,
        already_committed=False,
        reconciled=False,
        action_taken="escalated",
        detail="effect still not observed in authoritative state after retry",
    )
