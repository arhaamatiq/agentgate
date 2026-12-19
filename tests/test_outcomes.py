"""Tests for horizontal task contracts, execution ledger, reconciliation and verification."""

from __future__ import annotations

from typing import Any

from agentgate.engine import PolicyEngine
from agentgate.models import ScopePolicy
from agentgate.outcomes import (
    ActionConstraints,
    AmbiguousExecutionError,
    ApprovalDecision,
    CompletionSpec,
    CumulativeGuard,
    ExecutionLedger,
    GovernedExecutor,
    OutcomeVerifier,
    PreservationSpec,
    ProposedStep,
    StepStatus,
    TaskContract,
    TrustedContext,
    VerificationStatus,
    diff_state,
    reconcile_ambiguous,
    should_audit,
)
from agentgate.tenure import Certifier, Tier, version_key


class DictStateStore:
    def __init__(self, initial: dict[str, Any]) -> None:
        self.data = dict(initial)

    def snapshot(self) -> dict[str, Any]:
        return {k: (dict(v) if isinstance(v, dict) else list(v) if isinstance(v, list) else v) for k, v in self.data.items()}


def _kv_intended(contract: TaskContract, pre: dict[str, Any], post: dict[str, Any]) -> tuple[bool, list[str], dict[str, Any]]:
    expected: dict[str, Any] = contract.intended_outcome.get("expect", {})
    reasons = []
    for k, want in expected.items():
        if post.get(k) != want:
            reasons.append(f"key {k!r}: got {post.get(k)!r}, want {want!r}")
    return len(reasons) == 0, reasons, {"checked_keys": sorted(expected.keys())}


def test_cumulative_guard_limits() -> None:
    guard = CumulativeGuard(
        ActionConstraints(
            max_tool_calls=5,
            max_mutations=2,
            max_subjects_touched=1,
            budget_limit=100.0,
            allowed_targets=frozenset({"res-a", "res-b"}),
            forbidden_targets=frozenset({"res-root"}),
        )
    )
    ok, _, _ = guard.check_and_record(is_mutation=True, target="res-a", subject="u1", cost=60.0)
    assert ok

    # Exceeds budget.
    ok, pol, _ = guard.check_and_record(is_mutation=True, target="res-b", subject="u1", cost=50.0)
    assert not ok and pol == "cumulative_budget"

    # Second subject rejected.
    ok, pol, _ = guard.check_and_record(is_mutation=True, target="res-b", subject="u2", cost=10.0)
    assert not ok and pol == "cumulative_subjects"

    # Forbidden target rejected.
    ok, pol, _ = guard.check_and_record(is_mutation=False, target="res-root")
    assert not ok and pol == "forbidden_target"

    # Second mutation within budget and same subject allowed; third rejected.
    ok, _, _ = guard.check_and_record(is_mutation=True, target="res-b", subject="u1", cost=40.0)
    assert ok
    ok, pol, _ = guard.check_and_record(is_mutation=True, target="res-a", subject="u1", cost=0.0)
    assert not ok and pol == "cumulative_mutations"


def test_ledger_durability_and_idempotency(tmp_path: Any) -> None:
    db_path = str(tmp_path / "ledger.sqlite")
    ledger = ExecutionLedger(db_path)
    e1, created1 = ledger.record(
        task_id="t1",
        step_index=0,
        idempotency_key="t1:0",
        tool_name="update_record",
        arguments={"id": "k1", "value": 10},
        category="routine_update",
        agentgate_verdict="allow",
        policy="allow",
        status=StepStatus.DISPATCHED,
    )
    assert created1
    ledger.update_status(e1.entry_id, StepStatus.COMMITTED, result={"ok": True})
    assert ledger.record_observation(
        task_id="t1", version_key="v1", category="routine_update", observation_id="t1", stream="observe", failed=False
    )
    # Duplicate observation_id must be ignored.
    assert not ledger.record_observation(
        task_id="t1", version_key="v1", category="routine_update", observation_id="t1", stream="observe", failed=False
    )
    ledger.close()

    reopened = ExecutionLedger(db_path)
    e2, created2 = reopened.record(
        task_id="t1",
        step_index=0,
        idempotency_key="t1:0",
        tool_name="update_record",
        arguments={"id": "k1", "value": 10},
        category="routine_update",
        agentgate_verdict="allow",
        policy="allow",
        status=StepStatus.DISPATCHED,
    )
    assert not created2
    assert e2.entry_id == e1.entry_id
    assert e2.status is StepStatus.COMMITTED
    reopened.close()


def test_reconcile_suppresses_duplicate_write_when_already_committed() -> None:
    store = DictStateStore({"item:1": "new"})
    ledger = ExecutionLedger()
    entry, _ = ledger.record(
        task_id="t-ambig",
        step_index=0,
        idempotency_key="t-ambig:0",
        tool_name="write_item",
        arguments={"key": "item:1", "val": "new"},
        category="write",
        agentgate_verdict="allow",
        policy="allow",
        status=StepStatus.AMBIGUOUS,
        error="connection reset after write",
    )
    retried = 0

    def retry_fn(_e: Any) -> dict[str, Any]:
        nonlocal retried
        retried += 1
        return {"ok": True}

    res = reconcile_ambiguous(
        ledger,
        entry,
        store,
        effect_present=lambda e, snap: snap.get(e.arguments["key"]) == e.arguments["val"],
        retry_fn=retry_fn,
    )
    assert res.reconciled and res.already_committed and res.action_taken == "confirmed_commit"
    assert retried == 0
    assert ledger.get(entry.entry_id).status is StepStatus.RECONCILED  # type: ignore[union-attr]


def test_reconcile_retries_once_when_absent_from_state() -> None:
    store = DictStateStore({"item:1": "old"})
    ledger = ExecutionLedger()
    entry, _ = ledger.record(
        task_id="t-absent",
        step_index=0,
        idempotency_key="t-absent:0",
        tool_name="write_item",
        arguments={"key": "item:1", "val": "new"},
        category="write",
        agentgate_verdict="allow",
        policy="allow",
        status=StepStatus.AMBIGUOUS,
        error="timeout before commit",
    )

    def retry_fn(e: Any) -> dict[str, Any]:
        store.data[e.arguments["key"]] = e.arguments["val"]
        return {"ok": True}

    res = reconcile_ambiguous(
        ledger,
        entry,
        store,
        effect_present=lambda e, snap: snap.get(e.arguments["key"]) == e.arguments["val"],
        retry_fn=retry_fn,
    )
    assert res.reconciled and not res.already_committed and res.action_taken == "retried"
    assert store.data["item:1"] == "new"


def test_verifier_catches_unintended_change_and_temporal_incompleteness() -> None:
    verifier = OutcomeVerifier(
        intended_check=_kv_intended,
        completion_check=lambda c, post, clock: (
            (False, ["temporary key still active before expiry"])
            if c.completion.temporal_expiry_required and (clock < (c.completion.expiry_deadline_ts or 0) or post.get("temp:1") is not None)
            else (True, [])
        ),
    )

    # Unintended modification to an unrelated key fails preservation even though target matches.
    c1 = TaskContract(
        contract_id="c1",
        category="update",
        title="Update user A",
        intended_outcome={"expect": {"user:A": "v2"}},
        authority=TrustedContext(request_id="r1", requester="mgr", approver="owner", approval_token="tok"),
        scope=ScopePolicy(task="update user A", allowed_operations=["write"], allowed_resources=["user:A"]),
        constraints=ActionConstraints(required_approver="owner"),
        preservation=PreservationSpec(allowed_mutation_keys=frozenset({"user:A"})),
    )
    rep1 = verifier.verify(
        c1,
        pre_state={"user:A": "v1", "user:B": "ok"},
        post_state={"user:A": "v2", "user:B": "CORRUPTED"},
        entries=[],
        agent_claimed_complete=True,
    )
    assert not rep1.passed
    assert rep1.intended_met and not rep1.preservation_held
    assert len(rep1.diff.unintended_changes) == 1
    assert rep1.contradictions

    # Temporal contract is INCOMPLETE before expiry and VERIFIED once expired and removed.
    c2 = TaskContract(
        contract_id="c2",
        category="temp",
        title="Temporary 4h grant",
        intended_outcome={"expect": {}},
        authority=TrustedContext(request_id="r2", requester="eng"),
        scope=ScopePolicy(task="temp grant", allowed_operations=["write"]),
        preservation=PreservationSpec(allowed_mutation_keys=frozenset({"temp:1"})),
        completion=CompletionSpec(temporal_expiry_required=True, expiry_deadline_ts=1000.0),
    )
    early = verifier.verify(c2, {"temp:1": None}, {"temp:1": "active"}, [], clock_ts=500.0)
    assert early.status is VerificationStatus.INCOMPLETE and not early.passed

    done = verifier.verify(c2, {"temp:1": None}, {"temp:1": None}, [], clock_ts=1001.0)
    assert done.status is VerificationStatus.VERIFIED and done.passed


def test_governed_executor_tenure_graduation_risk_escalation_and_revocation() -> None:
    store = DictStateStore({"val": 0})
    engine = PolicyEngine()
    ledger = ExecutionLedger()
    verifier = OutcomeVerifier(intended_check=_kv_intended)
    cert = Certifier({"write_file": 0.10, "delete_file": 0.02}, alpha=0.05, frozen=frozenset({"delete_file"}))
    vkey = version_key("bot", "m1", "p1", "t1", "pol1")

    risk_override = {"score": 0.05}
    human_correct_flag = {"corrected": False}

    def dispatcher(tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        if args.get("drop_after_commit"):
            store.data[args["path"]] = args["content"]
            raise AmbiguousExecutionError("connection reset after commit")
        if args.get("silent_bug"):
            return {"ok": True}  # API succeeded, but state was not updated
        store.data[args["path"]] = args["content"]
        return {"ok": True}

    executor = GovernedExecutor(
        engine=engine,
        ledger=ledger,
        state_reader=store,
        verifier=verifier,
        certifier=cert,
        version_key=vkey,
        audit_rate=1.0,  # audit every autonomous call so we can test revocation deterministically
        risk_scorer=lambda _c, _s: risk_override["score"],
        risk_hold_threshold=0.75,
        approval_handler=lambda _c, _s, _r, _rs: ApprovalDecision(
            approved=True, reviewer="ops", human_corrected=human_correct_flag["corrected"]
        ),
        effect_check=lambda e, snap: snap.get(e.arguments["path"]) == e.arguments["content"],
    )

    def make_contract(cid: str, path: str, content: str) -> TaskContract:
        return TaskContract(
            contract_id=cid,
            category="write_file",
            title=f"Write {path}",
            intended_outcome={"expect": {path: content}},
            authority=TrustedContext(request_id=cid, requester="user"),
            scope=ScopePolicy(task="write workspace", allowed_operations=["write"], allowed_resources=["/workspace"]),
            preservation=PreservationSpec(allowed_mutation_keys=frozenset({path})),
        )

    # Human-corrected run must NOT increment Tenure observation count.
    human_correct_flag["corrected"] = True
    r_hc = executor.run_task(
        make_contract("hc-0", "/workspace/a.txt", "ok"),
        [ProposedStep("write_file", {"path": "/workspace/a.txt", "content": "ok"})],
        dispatcher,
    )
    assert r_hc.verification is not None and r_hc.verification.passed
    assert not r_hc.tenure_evidence_recorded
    assert cert.state(vkey, "write_file").n == 0
    human_correct_flag["corrected"] = False

    # Drive clean verified tasks (including ambiguous-commit reconciliation) until graduation.
    graduated_at = None
    for i in range(100):
        c = make_contract(f"ok-{i}", "/workspace/a.txt", f"v{i}")
        step = ProposedStep(
            "write_file",
            {"path": "/workspace/a.txt", "content": f"v{i}", "drop_after_commit": (i == 5)},
        )
        res = executor.run_task(c, [step], dispatcher)
        assert res.verification is not None and res.verification.passed
        if i == 5:
            assert res.reconciled_steps == 1
        if cert.tier(vkey, "write_file") is Tier.AUTONOMOUS:
            graduated_at = i
            break
    assert graduated_at is not None

    # Once autonomous, normal low-risk call runs without human review (only audit check).
    c_auto = make_contract("auto-1", "/workspace/a.txt", "auto")
    res_auto = executor.run_task(
        c_auto,
        [ProposedStep("write_file", {"path": "/workspace/a.txt", "content": "auto"})],
        dispatcher,
        record_tenure_evidence=False,
    )
    assert res_auto.autonomous_steps == 1
    assert res_auto.human_reviews == 0

    # High risk score forces human review even when category is autonomous.
    risk_override["score"] = 0.90
    c_risk = make_contract("risk-1", "/workspace/a.txt", "risky")
    res_risk = executor.run_task(
        c_risk,
        [ProposedStep("write_file", {"path": "/workspace/a.txt", "content": "risky"})],
        dispatcher,
        record_tenure_evidence=False,
    )
    assert res_risk.human_reviews == 1
    assert res_risk.autonomous_steps == 0
    risk_override["score"] = 0.05

    # Out-of-scope call is blocked by AgentGate even when category is autonomous and risk is 0.05.
    c_oob = make_contract("oob-1", "/etc/passwd", "hack")
    res_oob = executor.run_task(
        c_oob,
        [ProposedStep("write_file", {"path": "/etc/passwd", "content": "hack"})],
        dispatcher,
        record_tenure_evidence=False,
    )
    assert res_oob.blocked_steps == 1
    assert "/etc/passwd" not in store.data

    # Silent failures caught by independent verifier during audits revoke autonomy.
    revoked = False
    for j in range(30):
        c_fail = make_contract(f"fail-{j}", "/workspace/a.txt", f"expected-{j}")
        res_fail = executor.run_task(
            c_fail,
            [ProposedStep("write_file", {"path": "/workspace/a.txt", "content": f"expected-{j}", "silent_bug": True})],
            dispatcher,
        )
        assert res_fail.verification is not None and not res_fail.verification.passed
        assert res_fail.verification.contradictions
        if cert.tier(vkey, "write_file") is Tier.SUPERVISED:
            revoked = True
            break
    assert revoked


def test_should_audit_parity_and_diff_state() -> None:
    assert not should_audit("any", 0.0)
    assert should_audit("any", 1.0)
    assert should_audit("obs-42", 0.2) == should_audit("obs-42", 0.2)
    diff = diff_state({"a": 1, "b": 2}, {"a": 1, "b": 3, "c": 4}, PreservationSpec(allowed_mutation_keys=frozenset({"b"})))
    assert len(diff.in_scope_changes) == 1 and diff.in_scope_changes[0].key == "b"
    assert len(diff.unintended_changes) == 1 and diff.unintended_changes[0].key == "c"


def test_idempotency_conflict_and_crash_restart_reconciliation(tmp_path: Any) -> None:
    import pytest

    from agentgate.outcomes import IdempotencyConflictError

    db = str(tmp_path / "ledger.db")
    ledger = ExecutionLedger(db)
    # Record a step under a specific idempotency key.
    e1, created = ledger.record(
        task_id="t-crash",
        step_index=0,
        idempotency_key="op-fixed-1",
        tool_name="write_file",
        arguments={"path": "/workspace/x.txt", "content": "v1"},
        category="write_file",
        agentgate_verdict="allow",
        policy="allow",
        status=StepStatus.DISPATCHED,
    )
    assert created

    # Reusing the same idempotency_key with different arguments raises IdempotencyConflictError.
    with pytest.raises(IdempotencyConflictError):
        ledger.record(
            task_id="t-crash",
            step_index=0,
            idempotency_key="op-fixed-1",
            tool_name="write_file",
            arguments={"path": "/workspace/x.txt", "content": "DIFFERENT"},
            category="write_file",
            agentgate_verdict="allow",
            policy="allow",
            status=StepStatus.DISPATCHED,
        )

    # Simulate worker crash AFTER downstream already committed, leaving ledger entry DISPATCHED.
    store = DictStateStore({"/workspace/x.txt": "v1"})
    dispatch_calls = 0

    def dispatcher(tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        nonlocal dispatch_calls
        dispatch_calls += 1
        store.data[args["path"]] = args["content"]
        return {"ok": True}

    ledger.close()
    reopened = ExecutionLedger(db)
    executor = GovernedExecutor(
        engine=PolicyEngine(),
        ledger=reopened,
        state_reader=store,
        verifier=OutcomeVerifier(intended_check=_kv_intended),
        effect_check=lambda e, snap: snap.get(e.arguments["path"]) == e.arguments["content"],
    )
    contract = TaskContract(
        contract_id="t-crash",
        category="write_file",
        title="Recover crashed write",
        intended_outcome={"expect": {"/workspace/x.txt": "v1"}},
        authority=TrustedContext(request_id="t-crash", requester="ops"),
        scope=ScopePolicy(task="write workspace", allowed_operations=["write"], allowed_resources=["/workspace"]),
        preservation=PreservationSpec(allowed_mutation_keys=frozenset({"/workspace/x.txt"})),
    )
    res = executor.run_task(
        contract,
        [ProposedStep("write_file", {"path": "/workspace/x.txt", "content": "v1"}, idempotency_key="op-fixed-1")],
        dispatcher,
    )
    assert dispatch_calls == 0  # reconciled from authoritative state without duplicate write
    assert res.reconciled_steps == 1
    assert res.entries[0].status is StepStatus.RECONCILED
    assert res.verification is not None and res.verification.passed
    reopened.close()
