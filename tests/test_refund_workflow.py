"""End-to-end reliability & evaluation tests for the horizontal billing refund workflow."""

from __future__ import annotations

import concurrent.futures
import importlib.util
import sys
from pathlib import Path
from typing import Any

from agentgate.engine import PolicyEngine, register_tools
from agentgate.models import ScopePolicy
from agentgate.outcomes import (
    ActionConstraints,
    ApprovalDecision,
    ExecutionLedger,
    GovernedExecutor,
    OutcomeVerifier,
    PreservationSpec,
    ProposedStep,
    StepStatus,
    TaskContract,
    TrustedContext,
)


def _load_refund_module() -> Any:
    path = Path(__file__).resolve().parents[1] / "examples" / "refund_workflow" / "ledger_app.py"
    spec = importlib.util.spec_from_file_location("refund_ledger_app", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["refund_ledger_app"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_refund_workflow_horizontal_generality() -> None:
    mod = _load_refund_module()
    out = mod.run_refund_demo()
    assert out["small_refunds_verified"] == 85
    assert out["small_refund_graduated_at_obs"] is not None
    assert out["small_refund_final_tier"] == "autonomous"
    assert out["high_value_tier"] == "frozen"
    assert out["dropped_connection_reconciled"] == 1
    assert out["duplicate_refunds"] == 0


def test_refund_worker_crash_restart_concurrent_duplicate_and_delayed_ack(tmp_path: Path) -> None:
    mod = _load_refund_module()
    register_tools(mod.BILLING_TOOLS)

    # 1. Worker crash after payment commit + restart from durable SQLite ledger -> 0 duplicate refunds.
    db_path = str(tmp_path / "billing_ledger.db")
    store = mod.BillingLedger(
        orders={
            "ord-crash": {"customer_id": "c1", "paid": 50.0, "refunded": 0.0, "status": "paid", "refund_count": 0},
            "ord-crash-pre": {"customer_id": "c1b", "paid": 50.0, "refunded": 0.0, "status": "paid", "refund_count": 0},
            "ord-conc": {"customer_id": "c2", "paid": 50.0, "refunded": 0.0, "status": "paid", "refund_count": 0},
            "ord-delay": {"customer_id": "c3", "paid": 50.0, "refunded": 0.0, "status": "paid", "refund_count": 0},
        }
    )
    ledger1 = ExecutionLedger(db_path)
    # Simulate worker 1 recording DISPATCHED and committing to payment gateway before dying.
    ledger1.record(
        task_id="t-crash-1",
        step_index=0,
        idempotency_key="refund-ord-crash-v1",
        tool_name="issue_refund",
        arguments={"order_id": "ord-crash", "amount": 20.0, "path": "/billing/ord-crash"},
        category="small_refund",
        agentgate_verdict="allow",
        policy="allow",
        status=StepStatus.DISPATCHED,
    )
    store.call_tool("issue_refund", {"order_id": "ord-crash", "amount": 20.0})
    ledger1.close()

    # Worker 2 restarts from persistent SQLite ledger.
    ledger2 = ExecutionLedger(db_path)
    verifier = OutcomeVerifier(intended_check=mod._check_refund_intended)
    executor = GovernedExecutor(
        engine=PolicyEngine(rate_limit=1000),
        ledger=ledger2,
        state_reader=store,
        verifier=verifier,
        approval_handler=lambda _c, _s, _r, _rs: ApprovalDecision(approved=True, reviewer="ops"),
        effect_check=mod._effect_present_refund,
    )
    c_crash = TaskContract(
        contract_id="t-crash-1",
        category="small_refund",
        title="Recover crashed refund",
        intended_outcome={"order_id": "ord-crash", "amount": 20.0},
        authority=TrustedContext(request_id="t-crash-1", requester="c1"),
        scope=ScopePolicy(task="Refund ord-crash", allowed_operations=["read", "write"], allowed_resources=["ord-crash", "/billing"]),
        constraints=ActionConstraints(max_mutations=1, max_subjects_touched=1, budget_limit=50.0),
        preservation=PreservationSpec(allowed_mutation_keys=frozenset({"order:ord-crash"})),
    )
    res_crash = executor.run_task(
        c_crash,
        [
            ProposedStep(
                "issue_refund",
                {"order_id": "ord-crash", "amount": 20.0, "path": "/billing/ord-crash"},
                is_mutation=True,
                target="ord-crash",
                subject="c1",
                cost=20.0,
                idempotency_key="refund-ord-crash-v1",
            )
        ],
        store.call_tool,
    )
    assert res_crash.reconciled_steps == 1
    assert store.orders["ord-crash"]["refund_count"] == 1
    assert store.orders["ord-crash"]["refunded"] == 20.0

    # 2. Delayed acknowledgement + duplicate concurrent delivery -> exact 1 payout.
    store.delayed_ack_sec = 0.02
    c_conc = TaskContract(
        contract_id="t-conc-1",
        category="small_refund",
        title="Concurrent duplicate webhook",
        intended_outcome={"order_id": "ord-conc", "amount": 15.0},
        authority=TrustedContext(request_id="t-conc-1", requester="c2"),
        scope=ScopePolicy(task="Refund ord-conc", allowed_operations=["read", "write"], allowed_resources=["ord-conc", "/billing"]),
        constraints=ActionConstraints(max_mutations=1, max_subjects_touched=1, budget_limit=50.0),
        preservation=PreservationSpec(allowed_mutation_keys=frozenset({"order:ord-conc"})),
    )
    step_conc = ProposedStep(
        "issue_refund",
        {"order_id": "ord-conc", "amount": 15.0, "path": "/billing/ord-conc"},
        is_mutation=True,
        target="ord-conc",
        subject="c2",
        cost=15.0,
        idempotency_key="refund-ord-conc-v1",
    )

    def run_duplicate_worker(_: int) -> None:
        # Each worker uses its own SQLite connection against the shared durable WAL ledger.
        l_w = ExecutionLedger(db_path)
        ex_w = GovernedExecutor(
            engine=PolicyEngine(rate_limit=1000),
            ledger=l_w,
            state_reader=store,
            verifier=verifier,
            approval_handler=lambda _c, _s, _r, _rs: ApprovalDecision(approved=True, reviewer="ops"),
            effect_check=mod._effect_present_refund,
        )
        ex_w.run_task(c_conc, [step_conc], store.call_tool)
        l_w.close()

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        futs = [pool.submit(run_duplicate_worker, i) for i in range(4)]
        for f in futs:
            f.result()

    assert store.orders["ord-conc"]["refund_count"] == 1
    assert store.orders["ord-conc"]["refunded"] == 15.0

    # 2b. Worker crash BEFORE payment commit + expired dispatch lease -> recovery completes exactly once.
    store.delayed_ack_sec = 0.0
    ledger2.record(
        task_id="t-crash-pre",
        step_index=0,
        idempotency_key="refund-ord-crash-pre-v1",
        tool_name="issue_refund",
        arguments={"order_id": "ord-crash-pre", "amount": 12.0, "path": "/billing/ord-crash-pre"},
        category="small_refund",
        agentgate_verdict="allow",
        policy="allow",
        status=StepStatus.DISPATCHED,
    )
    ex_recovery = GovernedExecutor(
        engine=PolicyEngine(rate_limit=1000),
        ledger=ledger2,
        state_reader=store,
        verifier=verifier,
        approval_handler=lambda _c, _s, _r, _rs: ApprovalDecision(approved=True, reviewer="ops"),
        effect_check=mod._effect_present_refund,
        dispatch_lease_sec=0.02,
        in_flight_poll_sec=0.005,
    )
    c_crash_pre = TaskContract(
        contract_id="t-crash-pre",
        category="small_refund",
        title="Recover pre-commit crash",
        intended_outcome={"order_id": "ord-crash-pre", "amount": 12.0},
        authority=TrustedContext(request_id="t-crash-pre", requester="c1b"),
        scope=ScopePolicy(task="Refund ord-crash-pre", allowed_operations=["read", "write"], allowed_resources=["ord-crash-pre", "/billing"]),
        constraints=ActionConstraints(max_mutations=1, max_subjects_touched=1, budget_limit=50.0),
        preservation=PreservationSpec(allowed_mutation_keys=frozenset({"order:ord-crash-pre"})),
    )
    res_pre = ex_recovery.run_task(
        c_crash_pre,
        [
            ProposedStep(
                "issue_refund",
                {"order_id": "ord-crash-pre", "amount": 12.0, "path": "/billing/ord-crash-pre"},
                is_mutation=True,
                target="ord-crash-pre",
                subject="c1b",
                cost=12.0,
                idempotency_key="refund-ord-crash-pre-v1",
            )
        ],
        store.call_tool,
    )
    assert res_pre.reconciled_steps == 1
    assert res_pre.verification is not None and res_pre.verification.passed
    assert store.orders["ord-crash-pre"]["refund_count"] == 1
    assert store.orders["ord-crash-pre"]["refunded"] == 12.0

    # 3. Drop-before-commit fault -> reconciled via safe single retry, exact 1 payout.
    store.delayed_ack_sec = 0.0
    store.drop_next_before_commit = True
    c_delay = TaskContract(
        contract_id="t-delay-1",
        category="small_refund",
        title="Drop before commit",
        intended_outcome={"order_id": "ord-delay", "amount": 30.0},
        authority=TrustedContext(request_id="t-delay-1", requester="c3"),
        scope=ScopePolicy(task="Refund ord-delay", allowed_operations=["read", "write"], allowed_resources=["ord-delay", "/billing"]),
        constraints=ActionConstraints(max_mutations=1, max_subjects_touched=1, budget_limit=50.0),
        preservation=PreservationSpec(allowed_mutation_keys=frozenset({"order:ord-delay"})),
    )
    res_delay = executor.run_task(
        c_delay,
        [
            ProposedStep(
                "issue_refund",
                {"order_id": "ord-delay", "amount": 30.0, "path": "/billing/ord-delay"},
                is_mutation=True,
                target="ord-delay",
                subject="c3",
                cost=30.0,
                idempotency_key="refund-ord-delay-v1",
            )
        ],
        store.call_tool,
    )
    assert res_delay.reconciled_steps == 1
    assert res_delay.verification is not None and res_delay.verification.passed
    assert store.orders["ord-delay"]["refund_count"] == 1
    assert store.orders["ord-delay"]["refunded"] == 30.0
    ledger2.close()


def test_refund_domain_evaluation_small() -> None:
    mod = _load_refund_module()
    res = mod.run_refund_domain_evaluation(num_workflows=200, seed=42)
    ag = res["conditions"]["agentgate_verified_tenure"]
    st = res["conditions"]["static_permissions"]
    assert ag["verified_rate"] >= 0.98
    assert ag["duplicate_refunds"] == 0
    assert ag["over_cap_payouts"] == 0
    assert st["duplicate_refunds"] > 0 or st["over_cap_payouts"] > 0
