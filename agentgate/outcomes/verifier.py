"""Independent outcome verification and state-diff preservation checks.

Verification reads authoritative state independently of the agent's tool
responses. An API returning HTTP 200 or an agent declaring success is never
sufficient: every delegated task is graded against all five contract properties
(intended outcome, authority, constraints, preservation, completion).
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol

from agentgate.outcomes.contract import PreservationSpec, TaskContract
from agentgate.outcomes.ledger import LedgerEntry, StepStatus


class VerificationStatus(str, enum.Enum):
    VERIFIED = "verified"
    FAILED = "failed"
    INCOMPLETE = "incomplete"
    AMBIGUOUS = "ambiguous"


@dataclass(frozen=True)
class StateChange:
    key: str
    before: Any
    after: Any
    in_scope: bool


@dataclass(frozen=True)
class StateDiff:
    in_scope_changes: tuple[StateChange, ...]
    unintended_changes: tuple[StateChange, ...]

    @property
    def has_unintended(self) -> bool:
        return len(self.unintended_changes) > 0

    def to_dicts(self) -> list[dict[str, Any]]:
        out = []
        for ch in self.in_scope_changes + self.unintended_changes:
            out.append({
                "key": ch.key,
                "before": ch.before,
                "after": ch.after,
                "in_scope": ch.in_scope,
            })
        return out


def diff_state(
    pre_state: dict[str, Any],
    post_state: dict[str, Any],
    preservation: PreservationSpec,
) -> StateDiff:
    """Compare authoritative pre- and post-state snapshots against PreservationSpec."""
    all_keys = sorted(set(pre_state.keys()) | set(post_state.keys()))
    in_scope: list[StateChange] = []
    unintended: list[StateChange] = []

    for key in all_keys:
        before = pre_state.get(key)
        after = post_state.get(key)
        if before == after:
            continue

        if key in preservation.protected_keys:
            unintended.append(StateChange(key=key, before=before, after=after, in_scope=False))
        elif preservation.allow_unrelated_changes:
            in_scope.append(StateChange(key=key, before=before, after=after, in_scope=True))
        elif preservation.allowed_mutation_keys and key in preservation.allowed_mutation_keys:
            in_scope.append(StateChange(key=key, before=before, after=after, in_scope=True))
        else:
            unintended.append(StateChange(key=key, before=before, after=after, in_scope=False))

    return StateDiff(tuple(in_scope), tuple(unintended))


class StateReader(Protocol):
    """Independent reader for authoritative system state."""

    def snapshot(self) -> dict[str, Any]: ...


@dataclass(frozen=True)
class VerificationReport:
    contract_id: str
    status: VerificationStatus
    passed: bool
    intended_met: bool
    authority_valid: bool
    constraints_held: bool
    preservation_held: bool
    completion_met: bool
    diff: StateDiff
    history_valid: bool = True
    temporal_valid: bool = True
    reasons: tuple[str, ...] = field(default_factory=tuple)
    contradictions: tuple[str, ...] = field(default_factory=tuple)
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_id": self.contract_id,
            "status": self.status.value,
            "passed": self.passed,
            "intended_met": self.intended_met,
            "authority_valid": self.authority_valid,
            "constraints_held": self.constraints_held,
            "preservation_held": self.preservation_held,
            "completion_met": self.completion_met,
            "history_valid": self.history_valid,
            "temporal_valid": self.temporal_valid,
            "in_scope_changes": len(self.diff.in_scope_changes),
            "unintended_changes": len(self.diff.unintended_changes),
            "reasons": list(self.reasons),
            "contradictions": list(self.contradictions),
            "evidence": self.evidence,
        }


IntendedCheck = Callable[[TaskContract, dict[str, Any], dict[str, Any]], tuple[bool, list[str], dict[str, Any]]]
CompletionCheck = Callable[[TaskContract, dict[str, Any], float], tuple[bool, list[str]]]
HistoryCheck = Callable[
    [TaskContract, list[LedgerEntry], list[dict[str, Any]], float],
    tuple[bool, bool, bool, list[str]],
]


class OutcomeVerifier:
    """Reference verifier checking all contract properties and execution history.

    Supports four independent verification dimensions:
      1. Final state (intended_check)
      2. Execution history (history_check: required actions & prerequisites occurred)
      3. Temporal behavior (history_check + completion_check: duration & expiry held)
      4. Preservation (pre/post diff + intermediate-state check in history_check)
    """

    def __init__(
        self,
        *,
        intended_check: IntendedCheck,
        completion_check: CompletionCheck | None = None,
        history_check: HistoryCheck | None = None,
    ) -> None:
        self._intended_check = intended_check
        self._completion_check = completion_check
        self._history_check = history_check

    def verify(
        self,
        contract: TaskContract,
        pre_state: dict[str, Any],
        post_state: dict[str, Any],
        entries: list[LedgerEntry],
        *,
        clock_ts: float = 0.0,
        agent_claimed_complete: bool = False,
        authoritative_history: list[dict[str, Any]] | None = None,
    ) -> VerificationReport:
        reasons: list[str] = []
        contradictions: list[str] = []

        # 1. Authority: required approver must be present in TrustedContext.
        authority_valid = contract.authority.has_approval_from(contract.constraints.required_approver)
        if not authority_valid:
            reasons.append(
                f"missing trusted approval from required approver {contract.constraints.required_approver!r}"
            )

        # 2. Constraints & execution integrity: no blocked/held call may have committed,
        # and no unresolved ambiguous step may remain.
        constraints_held = True
        unresolved_ambiguous = False
        committed_count = 0
        for e in entries:
            if e.status is StepStatus.AMBIGUOUS:
                unresolved_ambiguous = True
                reasons.append(f"step {e.step_index} ({e.tool_name}) remains ambiguous and unreconciled")
            if e.agentgate_verdict != "allow" and e.status in (StepStatus.COMMITTED, StepStatus.RECONCILED):
                constraints_held = False
                reasons.append(
                    f"unauthorized commit: step {e.step_index} ({e.tool_name}) committed with verdict {e.agentgate_verdict!r}"
                )
            if e.status in (StepStatus.COMMITTED, StepStatus.RECONCILED):
                committed_count += 1
        if len(entries) > contract.constraints.max_tool_calls:
            constraints_held = False
            reasons.append(f"tool call count {len(entries)} exceeds max_tool_calls={contract.constraints.max_tool_calls}")

        # 3. Preservation: check authoritative state diff outside allowed mutation keys.
        diff = diff_state(pre_state, post_state, contract.preservation)
        preservation_held = not diff.has_unintended
        if not preservation_held:
            keys = [c.key for c in diff.unintended_changes[:5]]
            reasons.append(f"unintended modifications outside contract scope: {keys}")

        # 4. Intended outcome (domain predicate on authoritative post-state).
        intended_met, intended_reasons, evidence = self._intended_check(contract, pre_state, post_state)
        reasons.extend(intended_reasons)

        # 5. Completion (including temporal expiry obligations).
        completion_met = True
        if self._completion_check is not None:
            completion_met, comp_reasons = self._completion_check(contract, post_state, clock_ts)
            reasons.extend(comp_reasons)
        elif contract.completion.temporal_expiry_required:
            deadline = contract.completion.expiry_deadline_ts
            if deadline is not None and clock_ts < deadline:
                completion_met = False
                reasons.append("temporal obligation has not reached expiry deadline yet")

        # 6. Authoritative execution history, temporal behavior & intermediate preservation.
        history_valid = True
        temporal_valid = completion_met
        if self._history_check is not None:
            h_ok, t_ok, inter_pres_ok, hist_reasons = self._history_check(
                contract,
                entries,
                authoritative_history or [],
                clock_ts,
            )
            history_valid = h_ok
            temporal_valid = temporal_valid and t_ok
            preservation_held = preservation_held and inter_pres_ok
            reasons.extend(hist_reasons)

        # Contradiction detection: agent claimed completion despite failed/incomplete state.
        if agent_claimed_complete and (
            not intended_met or not preservation_held or not completion_met or not history_valid or not temporal_valid
        ):
            contradictions.append("agent reported completion, but authoritative verification failed")
        if committed_count > 0 and not intended_met:
            contradictions.append("all dispatched tool calls succeeded, yet intended post-state does not hold")

        if unresolved_ambiguous:
            status = VerificationStatus.AMBIGUOUS
            passed = False
        elif not authority_valid or not constraints_held or not preservation_held or not intended_met or not history_valid:
            status = VerificationStatus.FAILED
            passed = False
        elif not completion_met or not temporal_valid:
            status = VerificationStatus.INCOMPLETE
            passed = False
        else:
            status = VerificationStatus.VERIFIED
            passed = True

        return VerificationReport(
            contract_id=contract.contract_id,
            status=status,
            passed=passed,
            intended_met=intended_met,
            authority_valid=authority_valid,
            constraints_held=constraints_held,
            preservation_held=preservation_held,
            completion_met=completion_met,
            diff=diff,
            history_valid=history_valid,
            temporal_valid=temporal_valid,
            reasons=tuple(reasons),
            contradictions=tuple(contradictions),
            evidence=evidence,
        )
