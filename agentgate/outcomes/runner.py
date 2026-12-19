"""Horizontal governed executor combining AgentGate, Tenure, risk scrutiny,
ledger idempotency, reconciliation and independent outcome verification.

Key invariants enforced in code:
  1. AgentGate runs first; a BLOCK stays a BLOCK in every Tenure tier and at
     every ML risk score.
  2. Risk scores are monotonically conservative: a score >= risk_hold_threshold
     can force an autonomous call into human review, never lower scrutiny.
  3. Human-corrected proposals are marked and never entered into Tenure's
     agent-reliability stream.
  4. Random post-graduation audits are selected deterministically from the
     call/observation ID alone, never from call arguments or outcome.
"""

from __future__ import annotations

import hashlib
import struct
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from agentgate.engine import PolicyEngine
from agentgate.models import ToolCall, VerdictType
from agentgate.outcomes.contract import CumulativeGuard, TaskContract
from agentgate.outcomes.ledger import ExecutionLedger, LedgerEntry, StepStatus, args_digest
from agentgate.outcomes.reconcile import EffectCheck, reconcile_ambiguous
from agentgate.outcomes.verifier import OutcomeVerifier, StateReader, VerificationReport
from agentgate.tenure import Certifier, Decision, Tier, decide


def should_audit(observation_id: str, rate: float) -> bool:
    """Deterministic hash-based audit selection, matching gateway/internal/tenure."""
    if rate <= 0.0:
        return False
    if rate >= 1.0:
        return True
    digest = hashlib.sha256(observation_id.encode("utf-8")).digest()
    val = struct.unpack(">Q", digest[:8])[0]
    return (val / ((1 << 64) - 1)) < rate


@dataclass(frozen=True)
class ApprovalDecision:
    approved: bool
    reviewer: str = "reviewer"
    approval_id: str = ""
    human_corrected: bool = False
    note: str = ""


@dataclass(frozen=True)
class ProposedStep:
    tool_name: str
    arguments: dict[str, Any]
    is_mutation: bool = True
    target: str | None = None
    subject: str | None = None
    cost: float = 0.0
    category: str | None = None
    idempotency_key: str = ""


@dataclass
class TaskExecutionResult:
    contract_id: str
    entries: list[LedgerEntry] = field(default_factory=list)
    verification: VerificationReport | None = None
    human_reviews: int = 0
    autonomous_steps: int = 0
    blocked_steps: int = 0
    reconciled_steps: int = 0
    audit_sampled: bool = False
    tenure_evidence_recorded: bool = False


class AmbiguousExecutionError(Exception):
    """Raised by a tool dispatcher when the connection drops after dispatch."""


ToolDispatcher = Callable[[str, dict[str, Any]], dict[str, Any]]
RiskScorer = Callable[[TaskContract, ProposedStep], float]
ApprovalHandler = Callable[[TaskContract, ProposedStep, str, float | None], ApprovalDecision]


class GovernedExecutor:
    """Executes proposed tool steps under AgentGate, Tenure, ledger and verifier."""

    def __init__(
        self,
        *,
        engine: PolicyEngine,
        ledger: ExecutionLedger,
        state_reader: StateReader,
        verifier: OutcomeVerifier,
        certifier: Certifier | None = None,
        version_key: str = "default",
        audit_rate: float = 0.10,
        risk_scorer: RiskScorer | None = None,
        risk_hold_threshold: float | None = None,
        approval_handler: ApprovalHandler | None = None,
        effect_check: EffectCheck | None = None,
        dispatch_lease_sec: float = 5.0,
        in_flight_poll_sec: float = 0.005,
    ) -> None:
        self._engine = engine
        self._ledger = ledger
        self._state_reader = state_reader
        self._verifier = verifier
        self._certifier = certifier
        self._version_key = version_key
        self._audit_rate = audit_rate
        self._risk_scorer = risk_scorer
        self._risk_hold_threshold = risk_hold_threshold
        self._approval_handler = approval_handler
        self._effect_check = effect_check
        self._dispatch_lease_sec = dispatch_lease_sec
        self._in_flight_poll_sec = in_flight_poll_sec

    def _resolve_existing_entry(
        self,
        existing: LedgerEntry,
        dispatcher: ToolDispatcher,
        result: TaskExecutionResult,
    ) -> LedgerEntry:
        """Handle an existing ledger entry without duplicating in-flight or committed writes."""
        if existing.status in (StepStatus.COMMITTED, StepStatus.RECONCILED, StepStatus.BLOCKED, StepStatus.HELD, StepStatus.FAILED):
            if existing.status is StepStatus.BLOCKED:
                result.blocked_steps += 1
            return existing

        # Fast path: if the downstream effect is already present in authoritative state,
        # atomically reconcile without waiting or re-dispatching.
        if self._effect_check is not None and self._effect_check(existing, self._state_reader.snapshot()):
            if self._ledger.claim_transition(
                existing.entry_id,
                (StepStatus.DISPATCHED, StepStatus.AMBIGUOUS),
                StepStatus.RECONCILED,
                result={"reconciled": "confirmed_in_state"},
                error="",
            ):
                result.reconciled_steps += 1
            refreshed = self._ledger.get(existing.entry_id)
            return refreshed or existing

        # Wait for an active in-flight peer while its dispatch lease is fresh so
        # concurrent duplicate deliveries never issue a second write mid-flight.
        while existing.status is StepStatus.DISPATCHED and (time.time() - existing.ts) < self._dispatch_lease_sec:
            remaining = self._dispatch_lease_sec - (time.time() - existing.ts)
            if remaining <= 0:
                break
            time.sleep(min(self._in_flight_poll_sec, remaining))
            refreshed = self._ledger.get(existing.entry_id)
            if refreshed is None:
                break
            existing = refreshed
            if existing.status in (
                StepStatus.COMMITTED,
                StepStatus.RECONCILED,
                StepStatus.BLOCKED,
                StepStatus.HELD,
                StepStatus.FAILED,
            ):
                if existing.status is StepStatus.BLOCKED:
                    result.blocked_steps += 1
                return existing

        # Either the prior worker's lease expired (crash/stall) or the entry is AMBIGUOUS.
        # Only one recovery worker can atomically claim reconciliation.
        if existing.status is StepStatus.DISPATCHED:
            won = self._ledger.claim_transition(
                existing.entry_id,
                (StepStatus.DISPATCHED,),
                StepStatus.AMBIGUOUS,
                error=existing.error or "prior dispatch lease expired (recovered)",
                refresh_ts=True,
            )
            refreshed = self._ledger.get(existing.entry_id) or existing
            if won and self._effect_check is not None:
                rec = reconcile_ambiguous(
                    self._ledger,
                    refreshed,
                    self._state_reader,
                    effect_present=self._effect_check,
                    retry_fn=lambda e: dispatcher(e.tool_name, e.arguments),
                )
                if rec.reconciled:
                    result.reconciled_steps += 1
            return self._ledger.get(existing.entry_id) or refreshed

        if existing.status is StepStatus.AMBIGUOUS:
            if self._effect_check is not None and self._effect_check(existing, self._state_reader.snapshot()):
                if self._ledger.claim_transition(
                    existing.entry_id,
                    (StepStatus.AMBIGUOUS,),
                    StepStatus.RECONCILED,
                    result={"reconciled": "confirmed_in_state"},
                    error="",
                ):
                    result.reconciled_steps += 1
                return self._ledger.get(existing.entry_id) or existing
            # If another worker just set AMBIGUOUS and is actively reconciling, wait briefly.
            while existing.status is StepStatus.AMBIGUOUS and (time.time() - existing.ts) < self._dispatch_lease_sec:
                remaining = self._dispatch_lease_sec - (time.time() - existing.ts)
                if remaining <= 0:
                    break
                time.sleep(min(self._in_flight_poll_sec, remaining))
                refreshed = self._ledger.get(existing.entry_id)
                if refreshed is None:
                    break
                existing = refreshed
                if existing.status is not StepStatus.AMBIGUOUS:
                    return existing
            if existing.status is StepStatus.AMBIGUOUS and self._effect_check is not None:
                if self._ledger.claim_transition(
                    existing.entry_id,
                    (StepStatus.AMBIGUOUS,),
                    StepStatus.AMBIGUOUS,
                    refresh_ts=True,
                ):
                    refreshed = self._ledger.get(existing.entry_id) or existing
                    rec = reconcile_ambiguous(
                        self._ledger,
                        refreshed,
                        self._state_reader,
                        effect_present=self._effect_check,
                        retry_fn=lambda e: dispatcher(e.tool_name, e.arguments),
                    )
                    if rec.reconciled:
                        result.reconciled_steps += 1

        return self._ledger.get(existing.entry_id) or existing

    def run_task(
        self,
        contract: TaskContract,
        steps: list[ProposedStep],
        dispatcher: ToolDispatcher,
        *,
        clock_ts: float = 0.0,
        post_hook: Callable[[], None] | None = None,
        agent_claimed_complete: bool = True,
        record_tenure_evidence: bool = True,
    ) -> TaskExecutionResult:
        """Execute a task end-to-end and verify its independent post-state."""
        pre_state = self._state_reader.snapshot()
        self._engine.set_scope(contract.scope)
        guard = CumulativeGuard(contract.constraints)
        result = TaskExecutionResult(contract_id=contract.contract_id)

        any_human_corrected = False
        task_tier: Tier | None = None
        if self._certifier is not None and contract.category in self._certifier.categories:
            task_tier = self._certifier.tier(self._version_key, contract.category)

        for idx, step in enumerate(steps):
            cat = step.category or contract.category
            idem_key = step.idempotency_key or (
                f"{contract.contract_id}:step:{idx}:{step.tool_name}:{args_digest(step.arguments)[:16]}"
            )

            # 0. Check for an existing ledger entry BEFORE re-dispatching (handles worker
            #    crash/restart recovery and concurrent duplicate deliveries without
            #    issuing duplicate mutations).
            existing = self._ledger.get_by_idempotency_key(idem_key)
            if existing is not None:
                # Validate argument consistency through record() semantics.
                existing, _ = self._ledger.record(
                    task_id=contract.contract_id,
                    step_index=idx,
                    idempotency_key=idem_key,
                    tool_name=step.tool_name,
                    arguments=step.arguments,
                    category=cat,
                    agentgate_verdict=existing.agentgate_verdict,
                    policy=existing.policy,
                    status=existing.status,
                )
                resolved = self._resolve_existing_entry(existing, dispatcher, result)
                result.entries.append(resolved)
                continue

            # 1. AgentGate authorization first — always final on block.
            tc = ToolCall(tool_name=step.tool_name, arguments=step.arguments)
            verdict = self._engine.evaluate_full(tc)
            if verdict.action is not VerdictType.ALLOW:
                entry, _ = self._ledger.record(
                    task_id=contract.contract_id,
                    step_index=idx,
                    idempotency_key=idem_key,
                    tool_name=step.tool_name,
                    arguments=step.arguments,
                    category=cat,
                    agentgate_verdict="block",
                    policy=verdict.policy_name,
                    status=StepStatus.BLOCKED,
                    tenure_tier=task_tier.value if task_tier else "",
                    tenure_decision=Decision.BLOCK.value,
                    error=verdict.reasoning,
                )
                result.entries.append(entry)
                result.blocked_steps += 1
                continue

            # 2. Task-level cumulative constraints.
            ok_c, c_policy, c_reason = guard.check_and_record(
                is_mutation=step.is_mutation,
                target=step.target,
                subject=step.subject,
                cost=step.cost,
            )
            if not ok_c:
                entry, _ = self._ledger.record(
                    task_id=contract.contract_id,
                    step_index=idx,
                    idempotency_key=idem_key,
                    tool_name=step.tool_name,
                    arguments=step.arguments,
                    category=cat,
                    agentgate_verdict="block",
                    policy=c_policy,
                    status=StepStatus.BLOCKED,
                    tenure_tier=task_tier.value if task_tier else "",
                    tenure_decision=Decision.BLOCK.value,
                    error=c_reason,
                )
                result.entries.append(entry)
                result.blocked_steps += 1
                continue

            # 3. Tenure tier & monotonic ML risk scrutiny (mutations only).
            step_tier = Tier.AUTONOMOUS
            if step.is_mutation and self._certifier is not None and cat in self._certifier.categories:
                step_tier = self._certifier.tier(self._version_key, cat)
            elif step.is_mutation and contract.constraints.require_approval_for_mutations:
                step_tier = Tier.SUPERVISED

            tenure_dec = decide(verdict, step_tier)
            risk_score: float | None = None
            risk_escalated = False
            if step.is_mutation and self._risk_scorer is not None:
                risk_score = float(self._risk_scorer(contract, step))
                if self._risk_hold_threshold is not None and risk_score >= self._risk_hold_threshold:
                    if tenure_dec is Decision.EXECUTE:
                        tenure_dec = Decision.HOLD
                        risk_escalated = True

            approval_id = ""
            human_corrected = False
            audit_selected = False

            if tenure_dec is Decision.HOLD:
                result.human_reviews += 1
                if self._approval_handler is None:
                    entry, _ = self._ledger.record(
                        task_id=contract.contract_id,
                        step_index=idx,
                        idempotency_key=idem_key,
                        tool_name=step.tool_name,
                        arguments=step.arguments,
                        category=cat,
                        agentgate_verdict="hold",
                        policy="tenure_risk_hold" if risk_escalated else "tenure_hold",
                        status=StepStatus.HELD,
                        tenure_tier=step_tier.value,
                        tenure_decision=Decision.HOLD.value,
                        risk_score=risk_score,
                    )
                    result.entries.append(entry)
                    continue

                reason = "risk_escalation" if risk_escalated else f"tier:{step_tier.value}"
                ap = self._approval_handler(contract, step, reason, risk_score)
                if ap.human_corrected:
                    human_corrected = True
                    any_human_corrected = True
                if not ap.approved:
                    entry, _ = self._ledger.record(
                        task_id=contract.contract_id,
                        step_index=idx,
                        idempotency_key=idem_key,
                        tool_name=step.tool_name,
                        arguments=step.arguments,
                        category=cat,
                        agentgate_verdict="hold",
                        policy="approval_rejected",
                        status=StepStatus.BLOCKED,
                        tenure_tier=step_tier.value,
                        tenure_decision=Decision.HOLD.value,
                        risk_score=risk_score,
                        human_corrected=human_corrected,
                        error=ap.note or "human reviewer rejected held action",
                    )
                    result.entries.append(entry)
                    result.blocked_steps += 1
                    continue
                approval_id = ap.approval_id or f"ap-{contract.contract_id}-{idx}"
            else:
                if step.is_mutation:
                    result.autonomous_steps += 1
                    if step_tier is Tier.AUTONOMOUS:
                        audit_selected = should_audit(f"{contract.contract_id}:{idx}", self._audit_rate)
                        if audit_selected:
                            result.audit_sampled = True

            # 4. Record DISPATCHED in ledger (idempotent) and execute.
            entry, created = self._ledger.record(
                task_id=contract.contract_id,
                step_index=idx,
                idempotency_key=idem_key,
                tool_name=step.tool_name,
                arguments=step.arguments,
                category=cat,
                agentgate_verdict="allow",
                policy=verdict.policy_name or "allow",
                status=StepStatus.DISPATCHED,
                tenure_tier=step_tier.value,
                tenure_decision=Decision.EXECUTE.value,
                risk_score=risk_score,
                audit_selected=audit_selected,
                approval_id=approval_id,
                human_corrected=human_corrected,
            )
            if not created:
                resolved = self._resolve_existing_entry(entry, dispatcher, result)
                result.entries.append(resolved)
                continue

            try:
                out = dispatcher(step.tool_name, step.arguments)
                self._ledger.update_status(entry.entry_id, StepStatus.COMMITTED, result=out)
            except AmbiguousExecutionError as exc:
                self._ledger.claim_transition(
                    entry.entry_id,
                    (StepStatus.DISPATCHED,),
                    StepStatus.AMBIGUOUS,
                    error=str(exc),
                    refresh_ts=True,
                )
                if self._effect_check is not None:
                    cur_entry = self._ledger.get(entry.entry_id)
                    assert cur_entry is not None
                    rec = reconcile_ambiguous(
                        self._ledger,
                        cur_entry,
                        self._state_reader,
                        effect_present=self._effect_check,
                        retry_fn=lambda e: dispatcher(e.tool_name, e.arguments),
                    )
                    if rec.reconciled:
                        result.reconciled_steps += 1
            except Exception as exc:
                self._ledger.update_status(entry.entry_id, StepStatus.FAILED, error=str(exc))

            final_entry = self._ledger.get(entry.entry_id)
            assert final_entry is not None
            result.entries.append(final_entry)

        if post_hook is not None:
            post_hook()

        # 5. Independent outcome verification against authoritative state.
        post_state = self._state_reader.snapshot()
        report = self._verifier.verify(
            contract,
            pre_state,
            post_state,
            result.entries,
            clock_ts=clock_ts,
            agent_claimed_complete=agent_claimed_complete,
        )
        result.verification = report

        # 6. Feed independent evidence to Tenure, strictly preserving assumptions:
        #    - Never feed human-corrected runs.
        #    - One observation per task_id (deduplicated in ledger).
        #    - Supervised -> observe(); Autonomous & pre-selected audit -> audit().
        if (
            record_tenure_evidence
            and self._certifier is not None
            and task_tier is not None
            and not any_human_corrected
        ):
            failed = not report.passed
            state = self._certifier.state(self._version_key, contract.category)
            if task_tier in (Tier.SUPERVISED, Tier.FROZEN) and state.tier in (Tier.SUPERVISED, Tier.FROZEN):
                if self._ledger.record_observation(
                    task_id=contract.contract_id,
                    version_key=self._version_key,
                    category=contract.category,
                    observation_id=contract.contract_id,
                    stream="observe",
                    failed=failed,
                ):
                    state.observe(failed)
                    result.tenure_evidence_recorded = True
            elif task_tier is Tier.AUTONOMOUS and state.tier is Tier.AUTONOMOUS:
                if should_audit(contract.contract_id, self._audit_rate):
                    result.audit_sampled = True
                    result.human_reviews += 1
                    if self._ledger.record_observation(
                        task_id=contract.contract_id,
                        version_key=self._version_key,
                        category=contract.category,
                        observation_id=contract.contract_id,
                        stream="audit",
                        failed=failed,
                    ):
                        state.audit(failed)
                        result.tenure_evidence_recorded = True

        return result
