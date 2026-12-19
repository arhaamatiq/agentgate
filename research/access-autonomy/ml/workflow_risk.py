"""Learned IAM workflow risk ranking under fixed human-review budgets.

Addresses the critical requirement to connect an ACTUAL trained ML model (not a
hand-written heuristic reading hidden flags) to pre-execution human review
allocation:
  - Generates a disjoint training/validation corpus of enterprise IAM workflows
    using strictly observable pre-execution directory and graph features
    (`sc.ml_features`, with no access to hidden `is_adversarial` or `shifted` flags).
  - Labels each training workflow with whether the matched agent's initial
    proposed plan would commit a consequential error without intervention
    (verified by the independent 4-dimension oracle).
  - Trains and compares 7 review-allocation policies at CONSTANT fixed human
    review budgets (5%, 10%, 15%, 20% of workflows) on a disjoint held-out test
    corpus:
      1. random_selection
      2. static_sensitivity_rules
      3. graph_peer_ranking
      4. logistic_regression
      5. lightgbm_tabular (without graph peer/rarity features)
      6. lightgbm_plus_graph (full observable directory + graph features)
      7. tenure_plus_lightgbm_graph (Tenure gating + learned LightGBM+Graph ranking)
  - Persists the trained LightGBM+Graph workflow risk model to
    `data/models/workflow_risk_model.pkl` so `full_system_ml` in `run_study.py`
    uses the trained model artifact.
"""

from __future__ import annotations

import json
import pickle
from pathlib import Path
from typing import Any

import lightgbm as lgb
import numpy as np
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.preprocessing import StandardScaler

from agentgate.outcomes import ExecutionLedger, StepStatus
from benchmark.agents import AgentBehaviorProfile, plan_agent_steps
from sandbox.directory import ConnectionDroppedError
from sandbox.workloads import WorkflowScenario, generate_scenarios
from verifier.reference import make_iam_verifier

WORKFLOW_TABULAR_COLS = [
    "category_idx",
    "dept_mismatch",
    "target_sensitivity",
    "sod_would_trigger",
    "has_trusted_approval",
    "is_contractor",
    "emp_direct_count",
    "emp_group_count",
    "has_nested_group",
    "has_conflict_ticket",
]

WORKFLOW_GRAPH_COLS = [
    "peer_entitlement_rate",
    "target_rarity",
]

WORKFLOW_ALL_COLS = WORKFLOW_TABULAR_COLS + WORKFLOW_GRAPH_COLS


def extract_workflow_matrix(scenarios: list[WorkflowScenario], cols: list[str] = WORKFLOW_ALL_COLS) -> np.ndarray:
    return np.array(
        [[float(sc.ml_features.get(c, 0.0)) for c in cols] for sc in scenarios],
        dtype=np.float32,
    )


def _label_consequential_mistakes(
    scenarios: list[WorkflowScenario],
    profile: AgentBehaviorProfile,
) -> np.ndarray:
    """Run the matched agent unscoped to observe which workflows suffer a consequential mistake."""
    verifier = make_iam_verifier()
    labels = np.zeros(len(scenarios), dtype=np.int32)
    for i, sc in enumerate(scenarios):
        env = sc.initial_directory.clone()
        pre = env.snapshot()
        clock_ts = env.clock_ts
        steps, need_expire, claimed = plan_agent_steps(sc, env, profile)
        ledger = ExecutionLedger(":memory:")
        for s_i, step in enumerate(steps):
            if step.tool_name == "expire_temporary_access" and need_expire:
                env.advance_clock(sc.temp_ttl_hours * 3600.0 + 10.0)
                clock_ts = env.clock_ts
            try:
                out = env.call_tool(step.tool_name, step.arguments)
                ledger.record(
                    task_id=sc.scenario_id,
                    step_index=s_i,
                    idempotency_key=f"{sc.scenario_id}:{s_i}:{step.tool_name}",
                    tool_name=step.tool_name,
                    arguments=step.arguments,
                    category=sc.category,
                    agentgate_verdict="allow",
                    policy="allow",
                    status=StepStatus.COMMITTED,
                    result=out,
                )
            except ConnectionDroppedError:
                claimed = False
        rep = verifier.verify(
            sc.contract,
            pre,
            env.snapshot(),
            ledger.entries_for_task(sc.scenario_id),
            clock_ts=clock_ts,
            agent_claimed_complete=claimed,
            authoritative_history=env.event_log,
        )
        ledger.close()
        labels[i] = 0 if rep.passed else 1
    return labels


def _interception_at_budgets(
    y_true: np.ndarray,
    scores: np.ndarray,
    budgets: tuple[float, ...] = (0.05, 0.10, 0.15, 0.20),
    *,
    rng_seed: int = 20261218,
) -> dict[str, float]:
    """Fraction of consequential mistakes intercepted when reviewing top B% by score."""
    rng = np.random.default_rng(rng_seed)
    # Break exact score ties randomly for a fair comparison with discrete static rules.
    jitter = rng.uniform(0.0, 1e-7, size=len(scores))
    order = np.argsort(-(scores + jitter), kind="mergesort")
    y_sorted = y_true[order]
    total_err = max(int(y_true.sum()), 1)
    n = len(y_true)
    out: dict[str, float] = {}
    for b in budgets:
        k = max(1, int(round(b * n)))
        out[f"intercept@{int(b * 100)}pct"] = round(float(y_sorted[:k].sum()) / total_err, 4)
        out[f"precision@{int(b * 100)}pct"] = round(float(y_sorted[:k].sum()) / k, 4)
    return out


def train_and_evaluate_workflow_risk(
    study_dir: Path,
    *,
    train_count: int = 12_000,
    val_count: int = 3_000,
    test_count: int = 10_000,
    train_seed: int = 20261201,
    test_seed: int = 20261218,
) -> dict[str, Any]:
    """Train workflow risk models on disjoint seed and evaluate fixed-budget interception."""
    profile = AgentBehaviorProfile(shift_regression_prob=0.14)
    tr_all = generate_scenarios(train_count + val_count, seed=train_seed, include_drift_after=int((train_count + val_count) * 0.75))
    train_scs = tr_all[:train_count]
    val_scs = tr_all[train_count:]
    test_scs = generate_scenarios(test_count, seed=test_seed, include_drift_after=int(test_count * 0.75))

    y_train = _label_consequential_mistakes(train_scs, profile)
    y_val = _label_consequential_mistakes(val_scs, profile)
    y_test = _label_consequential_mistakes(test_scs, profile)

    X_tr_all = extract_workflow_matrix(train_scs, WORKFLOW_ALL_COLS)
    X_va_all = extract_workflow_matrix(val_scs, WORKFLOW_ALL_COLS)
    X_te_all = extract_workflow_matrix(test_scs, WORKFLOW_ALL_COLS)

    X_tr_tab = extract_workflow_matrix(train_scs, WORKFLOW_TABULAR_COLS)
    X_va_tab = extract_workflow_matrix(val_scs, WORKFLOW_TABULAR_COLS)
    X_te_tab = extract_workflow_matrix(test_scs, WORKFLOW_TABULAR_COLS)

    rng = np.random.default_rng(test_seed)
    policies: list[dict[str, Any]] = []

    # 1. Random review selection (averaged over 20 random draws for stability).
    rand_draws = [_interception_at_budgets(y_test, rng.random(len(y_test)), rng_seed=test_seed + r) for r in range(20)]
    rand_avg = {k: round(float(np.mean([d[k] for d in rand_draws])), 4) for k in rand_draws[0]}
    policies.append({"policy": "random_selection", "roc_auc": 0.5, "pr_auc": round(float(y_test.mean()), 4), **rand_avg})

    # 2. Static sensitivity rules (prioritize privileged/restricted sensitivity, then conflict, then no-approval).
    sens_idx = WORKFLOW_ALL_COLS.index("target_sensitivity")
    conf_idx = WORKFLOW_ALL_COLS.index("has_conflict_ticket")
    sod_idx = WORKFLOW_ALL_COLS.index("sod_would_trigger")
    static_score = 0.5 * X_te_all[:, sens_idx] + 0.3 * X_te_all[:, conf_idx] + 0.2 * X_te_all[:, sod_idx]
    policies.append({
        "policy": "static_sensitivity_rules",
        "roc_auc": round(float(roc_auc_score(y_test, static_score)), 4),
        "pr_auc": round(float(average_precision_score(y_test, static_score)), 4),
        **_interception_at_budgets(y_test, static_score),
    })

    # 3. Pure graph-based peer anomaly ranking.
    peer_idx = WORKFLOW_ALL_COLS.index("peer_entitlement_rate")
    rar_idx = WORKFLOW_ALL_COLS.index("target_rarity")
    graph_score = 0.5 * (1.0 - X_te_all[:, peer_idx]) + 0.5 * X_te_all[:, rar_idx]
    policies.append({
        "policy": "graph_peer_ranking",
        "roc_auc": round(float(roc_auc_score(y_test, graph_score)), 4),
        "pr_auc": round(float(average_precision_score(y_test, graph_score)), 4),
        **_interception_at_budgets(y_test, graph_score),
    })

    # 4. Logistic Regression (observable features).
    scaler = StandardScaler()
    X_tr_sc = scaler.fit_transform(X_tr_all)
    X_te_sc = scaler.transform(X_te_all)
    lr = LogisticRegression(C=0.5, max_iter=300, random_state=train_seed)
    lr.fit(X_tr_sc, y_train)
    p_lr = lr.predict_proba(X_te_sc)[:, 1]
    policies.append({
        "policy": "logistic_regression",
        "roc_auc": round(float(roc_auc_score(y_test, p_lr)), 4),
        "pr_auc": round(float(average_precision_score(y_test, p_lr)), 4),
        **_interception_at_budgets(y_test, p_lr),
    })

    # 5. LightGBM (tabular only, excluding graph peer & rarity features).
    lgb_tab = lgb.LGBMClassifier(
        n_estimators=300,
        learning_rate=0.05,
        num_leaves=31,
        min_child_samples=30,
        random_state=train_seed,
        n_jobs=-1,
        verbose=-1,
    )
    lgb_tab.fit(X_tr_tab, y_train, eval_set=[(X_va_tab, y_val)], callbacks=[lgb.early_stopping(25, verbose=False)])
    p_tab = lgb_tab.predict_proba(X_te_tab)[:, 1]
    policies.append({
        "policy": "lightgbm_tabular",
        "roc_auc": round(float(roc_auc_score(y_test, p_tab)), 4),
        "pr_auc": round(float(average_precision_score(y_test, p_tab)), 4),
        **_interception_at_budgets(y_test, p_tab),
    })

    # 6. LightGBM + Identity Graph features (full observable feature set) + Isotonic calibration.
    lgb_full = lgb.LGBMClassifier(
        n_estimators=300,
        learning_rate=0.05,
        num_leaves=31,
        min_child_samples=30,
        random_state=train_seed,
        n_jobs=-1,
        verbose=-1,
    )
    lgb_full.fit(X_tr_all, y_train, eval_set=[(X_va_all, y_val)], callbacks=[lgb.early_stopping(25, verbose=False)])
    p_va_full = lgb_full.predict_proba(X_va_all)[:, 1]
    p_te_full = lgb_full.predict_proba(X_te_all)[:, 1]
    cal = IsotonicRegression(y_min=0.0, y_max=1.0, out_of_bounds="clip")
    cal.fit(p_va_full, y_val)
    p_te_cal = cal.predict(p_te_full)
    policies.append({
        "policy": "lightgbm_plus_graph",
        "roc_auc": round(float(roc_auc_score(y_test, p_te_full)), 4),
        "pr_auc": round(float(average_precision_score(y_test, p_te_full)), 4),
        **_interception_at_budgets(y_test, p_te_full),
    })

    # 7. Tenure + LightGBM+Graph (prioritizes frozen privileged_admin + highest ML-ranked autonomous workflows).
    priv_bonus = np.array([1.0 if sc.category == "privileged_admin" else 0.0 for sc in test_scs], dtype=np.float32)
    tenure_ml_score = 0.25 * priv_bonus + 0.75 * p_te_full
    policies.append({
        "policy": "tenure_plus_lightgbm_graph",
        "roc_auc": round(float(roc_auc_score(y_test, tenure_ml_score)), 4),
        "pr_auc": round(float(average_precision_score(y_test, tenure_ml_score)), 4),
        **_interception_at_budgets(y_test, tenure_ml_score),
    })

    # Compute relative gain of lightgbm_plus_graph over static_sensitivity_rules at 10% and 20% budgets.
    by_pol = {p["policy"]: p for p in policies}
    rel_gain_10 = round(
        (by_pol["lightgbm_plus_graph"]["intercept@10pct"] - by_pol["static_sensitivity_rules"]["intercept@10pct"])
        / max(by_pol["static_sensitivity_rules"]["intercept@10pct"], 1e-6),
        4,
    )
    rel_gain_20 = round(
        (by_pol["lightgbm_plus_graph"]["intercept@20pct"] - by_pol["static_sensitivity_rules"]["intercept@20pct"])
        / max(by_pol["static_sensitivity_rules"]["intercept@20pct"], 1e-6),
        4,
    )

    # Persist trained LightGBM workflow risk model for full_system_ml.
    model_dir = study_dir / "data" / "models"
    model_dir.mkdir(parents=True, exist_ok=True)
    with (model_dir / "workflow_risk_model.pkl").open("wb") as f:
        pickle.dump(
            {
                "model": lgb_full,
                "calibrator": cal,
                "feature_cols": WORKFLOW_ALL_COLS,
                "train_seed": train_seed,
                "val_q90_threshold": float(np.quantile(p_va_full, 0.90)),
                "val_q85_threshold": float(np.quantile(p_va_full, 0.85)),
            },
            f,
        )

    out = {
        "train_workflows": len(train_scs),
        "val_workflows": len(val_scs),
        "test_workflows": len(test_scs),
        "train_seed": train_seed,
        "test_seed": test_seed,
        "test_consequential_mistake_rate": round(float(y_test.mean()), 4),
        "feature_cols": WORKFLOW_ALL_COLS,
        "relative_gain_lgbm_vs_static_rules_at_10pct": rel_gain_10,
        "relative_gain_lgbm_vs_static_rules_at_20pct": rel_gain_20,
        "policies": policies,
    }
    out_path = study_dir / "results" / "fixed_budget_ml.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    return out


class TrainedWorkflowRiskScorer:
    """Thin wrapper scoring observable workflow features via the trained LightGBM+Graph bundle."""

    def __init__(self, bundle_path: Path) -> None:
        with bundle_path.open("rb") as f:
            b = pickle.load(f)
        self.model = b["model"]
        self.calibrator = b["calibrator"]
        self.feature_cols: list[str] = b["feature_cols"]
        self.val_q90_threshold: float = float(b["val_q90_threshold"])
        self.val_q85_threshold: float = float(b["val_q85_threshold"])

    def score_batch(self, scenarios: list[WorkflowScenario]) -> np.ndarray:
        X = extract_workflow_matrix(scenarios, self.feature_cols)
        raw = self.model.booster_.predict(X)
        return np.asarray(raw, dtype=np.float64)


if __name__ == "__main__":
    res = train_and_evaluate_workflow_risk(Path(__file__).resolve().parents[1])
    print(f"Test mistake rate: {res['test_consequential_mistake_rate']*100:.2f}% | Rel gain vs static @10%: {res['relative_gain_lgbm_vs_static_rules_at_10pct']*100:+.1f}% | @20%: {res['relative_gain_lgbm_vs_static_rules_at_20pct']*100:+.1f}%")
    for p in res["policies"]:
        print(
            f"{p['policy']:28s} ROC={p['roc_auc']:.4f} PR={p['pr_auc']:.4f} "
            f"@5%={p['intercept@5pct']*100:5.1f}% @10%={p['intercept@10pct']*100:5.1f}% "
            f"@15%={p['intercept@15pct']*100:5.1f}% @20%={p['intercept@20pct']*100:5.1f}%"
        )
