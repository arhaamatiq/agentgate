"""Strictly leak-free temporal ML & graph evaluation on UCI Amazon Access v2.0.

Reads the versioned Apache Iceberg warehouse (`iam.employees`, `iam.pit_features`)
built from the 715,651 valid UCI Amazon Access historical events, constructs the
training-era Identity-Resource Graph (`ml/graph.py`), and evaluates six models on
a strict chronological 60/20/20 split predicting `auth_delay_gt_60s`
(authorization delay exceeding 60 seconds — explicitly an operational latency
proxy, not a confirmed human-review label):

  1. graph_peer_scorer     Pure structural org-hierarchy & bipartite graph score
  2. isolation_forest      Unsupervised anomaly detection baseline
  3. logistic_regression   L2-regularized linear baseline
  4. spectral_graph_mlp    Learned bipartite SVD embeddings + MLP classifier
  5. xgboost               Gradient-boosted decision trees
  6. lightgbm              Gradient-boosted decision trees

Also evaluates:
  - LightGBM tabular-only vs LightGBM + Identity Graph ablation
  - Multi-threshold delay sensitivity (30s, 60s, 300s, 3600s)
  - Validation-fit isotonic calibration (Brier score, ECE)
  - PSI/KS distribution drift across chronological quarters
"""

from __future__ import annotations

import argparse
import json
import pickle
import time
from pathlib import Path
from typing import Any

import lightgbm as lgb
import numpy as np
import pandas as pd
import xgboost as xgb
from pyiceberg.catalog.sql import SqlCatalog
from scipy.stats import ks_2samp
from sklearn.ensemble import IsolationForest
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, brier_score_loss, roc_auc_score
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import StandardScaler

from ml.graph import IdentityResourceGraph

PIT_FEATURE_COLS = [
    "is_remove",
    "prior_login_events",
    "prior_login_removes",
    "prior_login_resolved",
    "prior_login_delayed_60s",
    "prior_target_events",
    "prior_target_resolved",
    "prior_target_delayed_60s",
    "prior_target_removes",
    "prior_dept_target_events",
    "prior_mgr_target_events",
    "prior_jf_target_events",
    "prior_pair_events",
    "sec_since_prev_login_req",
    "req_hour",
    "req_dow",
    "prior_target_delay_rate",
    "prior_login_delay_rate",
    "dept_target_share",
    "mgr_target_share",
    "jf_target_share",
]

# Non-delay-history subset used for fair multi-threshold sensitivity across 30s/60s/300s/3600s.
NON_DELAY_HISTORY_COLS = [
    "is_remove",
    "prior_login_events",
    "prior_login_removes",
    "prior_target_events",
    "prior_target_removes",
    "prior_dept_target_events",
    "prior_mgr_target_events",
    "prior_jf_target_events",
    "prior_pair_events",
    "sec_since_prev_login_req",
    "req_hour",
    "req_dow",
    "dept_target_share",
    "mgr_target_share",
    "jf_target_share",
]

GRAPH_FEATURE_COLS = [
    "graph_dept_peer_rate",
    "graph_mgr_peer_rate",
    "graph_jf_peer_rate",
    "graph_r1_peer_rate",
    "graph_target_deg_log",
    "graph_user_deg_log",
    "graph_target_entropy",
    "graph_target_seen",
    "graph_peer_anomaly",
    "graph_svd_cosine",
]

ALL_FEATURE_COLS = PIT_FEATURE_COLS + GRAPH_FEATURE_COLS


def expected_calibration_error(y_true: np.ndarray, y_prob: np.ndarray, bins: int = 15) -> float:
    edges = np.linspace(0.0, 1.0, bins + 1)
    ece = 0.0
    n = len(y_true)
    for i in range(bins):
        lo, hi = edges[i], edges[i + 1]
        mask = (y_prob >= lo) & (y_prob < hi if i < bins - 1 else y_prob <= hi)
        cnt = int(mask.sum())
        if cnt == 0:
            continue
        acc = float(y_true[mask].mean())
        conf = float(y_prob[mask].mean())
        ece += (cnt / n) * abs(acc - conf)
    return float(ece)


def recall_at_budgets(y_true: np.ndarray, scores: np.ndarray, budgets: tuple[float, ...] = (0.01, 0.05, 0.10, 0.20)) -> dict[str, float]:
    order = np.argsort(-scores, kind="mergesort")
    y_sorted = y_true[order]
    total_pos = max(int(y_true.sum()), 1)
    n = len(y_true)
    out: dict[str, float] = {}
    for b in budgets:
        k = max(1, int(round(b * n)))
        out[f"recall@{int(b * 100)}pct"] = round(float(y_sorted[:k].sum()) / total_pos, 4)
        out[f"precision@{int(b * 100)}pct"] = round(float(y_sorted[:k].sum()) / k, 4)
    return out


def compute_psi(reference: np.ndarray, current: np.ndarray, bins: int = 10) -> float:
    qs = np.linspace(0.0, 1.0, bins + 1)
    edges = np.unique(np.quantile(reference, qs))
    if len(edges) < 3:
        return 0.0
    ref_hist, _ = np.histogram(reference, bins=edges)
    cur_hist, _ = np.histogram(current, bins=edges)
    ref_p = np.clip(ref_hist / max(ref_hist.sum(), 1), 1e-6, 1.0)
    cur_p = np.clip(cur_hist / max(cur_hist.sum(), 1), 1e-6, 1.0)
    return float(np.sum((cur_p - ref_p) * np.log(cur_p / ref_p)))


def _evaluate_predictions(
    name: str,
    y_val: np.ndarray,
    val_raw: np.ndarray,
    y_test: np.ndarray,
    test_raw: np.ndarray,
    *,
    train_sec: float,
) -> tuple[dict[str, Any], IsotonicRegression]:
    iso = IsotonicRegression(y_min=0.0, y_max=1.0, out_of_bounds="clip")
    iso.fit(val_raw, y_val)
    test_cal = iso.predict(test_raw)

    raw_clipped = np.clip(test_raw, 0.0, 1.0)
    metrics = {
        "model": name,
        "roc_auc": round(float(roc_auc_score(y_test, test_raw)), 4),
        "pr_auc": round(float(average_precision_score(y_test, test_raw)), 4),
        "brier_raw": round(float(brier_score_loss(y_test, raw_clipped)), 4),
        "brier_calibrated": round(float(brier_score_loss(y_test, test_cal)), 4),
        "ece_raw": round(expected_calibration_error(y_test, raw_clipped), 4),
        "ece_calibrated": round(expected_calibration_error(y_test, test_cal), 4),
        **recall_at_budgets(y_test, test_raw),
        "train_seconds": round(train_sec, 2),
    }
    return metrics, iso


def load_iceberg_frames(study_dir: Path) -> tuple[pd.DataFrame, pd.DataFrame]:
    warehouse_dir = study_dir / "warehouse"
    catalog = SqlCatalog(
        "access_autonomy",
        **{
            "uri": f"sqlite:///{warehouse_dir / 'iceberg.db'}",
            "warehouse": f"file://{warehouse_dir / 'tables'}",
        },
    )
    emp_df = catalog.load_table("iam.employees").scan().to_arrow().to_pandas()
    pit_df = catalog.load_table("iam.pit_features").scan().to_arrow().to_pandas()
    return emp_df, pit_df


def run_training_and_evaluation(study_dir: Path, *, max_train_rows: int = 250_000) -> dict[str, Any]:
    emp_df, pit_df = load_iceberg_frames(study_dir)

    train_df = pit_df[pit_df["temporal_split"] == "train"].copy()
    val_df = pit_df[pit_df["temporal_split"] == "val"].copy()
    test_df = pit_df[pit_df["temporal_split"] == "test"].copy()

    # Build Identity-Resource Graph strictly on training-era events (zero future leakage).
    t0 = time.perf_counter()
    graph = IdentityResourceGraph.fit(emp_df, train_df, svd_dim=24)
    graph_fit_sec = time.perf_counter() - t0

    g_train = graph.extract_features(train_df)
    g_val = graph.extract_features(val_df)
    g_test = graph.extract_features(test_df)

    train_full = pd.concat([train_df.reset_index(drop=True), g_train.reset_index(drop=True)], axis=1)
    val_full = pd.concat([val_df.reset_index(drop=True), g_val.reset_index(drop=True)], axis=1)
    test_full = pd.concat([test_df.reset_index(drop=True), g_test.reset_index(drop=True)], axis=1)

    for frame in (train_full, val_full, test_full):
        for col in (
            "prior_login_events",
            "prior_login_resolved",
            "prior_target_events",
            "prior_target_resolved",
            "prior_dept_target_events",
            "prior_mgr_target_events",
            "prior_jf_target_events",
            "prior_pair_events",
        ):
            frame[col] = np.log1p(np.maximum(frame[col].astype(np.float64), 0.0))
        frame["sec_since_prev_login_req"] = np.log1p(np.maximum(frame["sec_since_prev_login_req"].astype(np.float64), 0.0))

    X_train_all = train_full[ALL_FEATURE_COLS].astype(np.float32).to_numpy()
    y_train_all = train_full["auth_delay_gt_60s"].astype(np.int32).to_numpy()
    X_val = val_full[ALL_FEATURE_COLS].astype(np.float32).to_numpy()
    y_val = val_full["auth_delay_gt_60s"].astype(np.int32).to_numpy()
    X_test = test_full[ALL_FEATURE_COLS].astype(np.float32).to_numpy()
    y_test = test_full["auth_delay_gt_60s"].astype(np.int32).to_numpy()

    rng = np.random.default_rng(20261218)
    sub_idx = rng.choice(len(X_train_all), size=min(max_train_rows, len(X_train_all)), replace=False)
    sub_idx.sort()
    X_train_sub, y_train_sub = X_train_all[sub_idx], y_train_all[sub_idx]

    scaler = StandardScaler()
    X_train_sub_sc = scaler.fit_transform(X_train_sub)
    X_val_sc = scaler.transform(X_val)
    X_test_sc = scaler.transform(X_test)

    results: list[dict[str, Any]] = []

    # 1. Pure Graph Peer-Group Scorer (unsupervised structural baseline).
    t0 = time.perf_counter()
    peer_idx = ALL_FEATURE_COLS.index("graph_peer_anomaly")
    m_peer, _ = _evaluate_predictions(
        "graph_peer_scorer", y_val, X_val[:, peer_idx], y_test, X_test[:, peer_idx], train_sec=time.perf_counter() - t0
    )
    results.append(m_peer)

    # 2. Isolation Forest (unsupervised anomaly detector).
    t0 = time.perf_counter()
    iso_idx = rng.choice(len(X_train_sub_sc), size=min(80_000, len(X_train_sub_sc)), replace=False)
    iforest = IsolationForest(n_estimators=120, max_samples=512, contamination="auto", random_state=20261218, n_jobs=-1)
    iforest.fit(X_train_sub_sc[iso_idx])
    val_if = -iforest.score_samples(X_val_sc)
    test_if = -iforest.score_samples(X_test_sc)
    lo_if, hi_if = float(np.quantile(val_if, 0.01)), float(np.quantile(val_if, 0.99))
    val_if_n = np.clip((val_if - lo_if) / max(hi_if - lo_if, 1e-6), 0.0, 1.0)
    test_if_n = np.clip((test_if - lo_if) / max(hi_if - lo_if, 1e-6), 0.0, 1.0)
    m_if, _ = _evaluate_predictions("isolation_forest", y_val, val_if_n, y_test, test_if_n, train_sec=time.perf_counter() - t0)
    results.append(m_if)

    # 3. Logistic Regression (L2).
    t0 = time.perf_counter()
    lr = LogisticRegression(C=0.5, max_iter=300, random_state=20261218)
    lr.fit(X_train_sub_sc, y_train_sub)
    m_lr, _ = _evaluate_predictions(
        "logistic_regression",
        y_val,
        lr.predict_proba(X_val_sc)[:, 1],
        y_test,
        lr.predict_proba(X_test_sc)[:, 1],
        train_sec=time.perf_counter() - t0,
    )
    results.append(m_lr)

    # 4. LightGBM (PIT + Graph, full training era, early stopping on val).
    t0 = time.perf_counter()
    lgbm = lgb.LGBMClassifier(
        n_estimators=400,
        learning_rate=0.05,
        num_leaves=63,
        subsample_for_bin=100_000,
        colsample_bytree=0.85,
        subsample=0.85,
        min_child_samples=50,
        random_state=20261218,
        n_jobs=-1,
        verbose=-1,
    )
    lgbm.fit(
        X_train_all,
        y_train_all,
        eval_set=[(X_val, y_val)],
        callbacks=[lgb.early_stopping(30, verbose=False)],
    )
    val_lgb = lgbm.predict_proba(X_val)[:, 1]
    test_lgb = lgbm.predict_proba(X_test)[:, 1]
    m_lgb, iso_lgb = _evaluate_predictions("lightgbm", y_val, val_lgb, y_test, test_lgb, train_sec=time.perf_counter() - t0)
    results.append(m_lgb)

    # 4b. Ablation: LightGBM tabular-only (PIT features without Identity Graph features).
    t0 = time.perf_counter()
    n_pit = len(PIT_FEATURE_COLS)
    lgbm_tab = lgb.LGBMClassifier(
        n_estimators=400,
        learning_rate=0.05,
        num_leaves=63,
        subsample_for_bin=100_000,
        colsample_bytree=0.85,
        subsample=0.85,
        min_child_samples=50,
        random_state=20261218,
        n_jobs=-1,
        verbose=-1,
    )
    lgbm_tab.fit(
        X_train_all[:, :n_pit],
        y_train_all,
        eval_set=[(X_val[:, :n_pit], y_val)],
        callbacks=[lgb.early_stopping(30, verbose=False)],
    )
    m_lgb_tab, _ = _evaluate_predictions(
        "lightgbm_tabular_only",
        y_val,
        lgbm_tab.predict_proba(X_val[:, :n_pit])[:, 1],
        y_test,
        lgbm_tab.predict_proba(X_test[:, :n_pit])[:, 1],
        train_sec=time.perf_counter() - t0,
    )

    # 5. XGBoost (full training era, early stopping on val).
    t0 = time.perf_counter()
    xgbm = xgb.XGBClassifier(
        n_estimators=400,
        learning_rate=0.05,
        max_depth=7,
        subsample=0.85,
        colsample_bytree=0.85,
        min_child_weight=25,
        tree_method="hist",
        eval_metric="aucpr",
        early_stopping_rounds=30,
        random_state=20261218,
        n_jobs=-1,
    )
    xgbm.fit(X_train_all, y_train_all, eval_set=[(X_val, y_val)], verbose=False)
    m_xgb, _ = _evaluate_predictions(
        "xgboost",
        y_val,
        xgbm.predict_proba(X_val)[:, 1],
        y_test,
        xgbm.predict_proba(X_test)[:, 1],
        train_sec=time.perf_counter() - t0,
    )
    results.append(m_xgb)

    # 6. Learned Spectral Graph + MLP model.
    t0 = time.perf_counter()
    mlp = MLPClassifier(
        hidden_layer_sizes=(64, 32),
        activation="relu",
        alpha=1e-3,
        batch_size=1024,
        max_iter=25,
        early_stopping=True,
        validation_fraction=0.1,
        random_state=20261218,
    )
    mlp.fit(X_train_sub_sc, y_train_sub)
    m_mlp, _ = _evaluate_predictions(
        "spectral_graph_mlp",
        y_val,
        mlp.predict_proba(X_val_sc)[:, 1],
        y_test,
        mlp.predict_proba(X_test_sc)[:, 1],
        train_sec=time.perf_counter() - t0,
    )
    results.append(m_mlp)

    # Multi-threshold delay sensitivity (30s, 60s, 300s, 3600s) using strictly
    # threshold-independent features (NON_DELAY_HISTORY_COLS + GRAPH_FEATURE_COLS)
    # so every threshold is compared on equal footing without 60s-specific history.
    sens_cols = NON_DELAY_HISTORY_COLS + GRAPH_FEATURE_COLS
    Xs_tr = train_full[sens_cols].astype(np.float32).to_numpy()
    Xs_va = val_full[sens_cols].astype(np.float32).to_numpy()
    Xs_te = test_full[sens_cols].astype(np.float32).to_numpy()
    threshold_sensitivity: dict[str, dict[str, float]] = {}
    for label_col in ("auth_delay_gt_30s", "auth_delay_gt_60s", "auth_delay_gt_300s", "auth_delay_gt_3600s"):
        yt_tr = train_full[label_col].astype(np.int32).to_numpy()
        yt_va = val_full[label_col].astype(np.int32).to_numpy()
        yt_te = test_full[label_col].astype(np.int32).to_numpy()
        clf_s = lgb.LGBMClassifier(
            n_estimators=250,
            learning_rate=0.05,
            num_leaves=63,
            colsample_bytree=0.85,
            subsample=0.85,
            min_child_samples=50,
            random_state=20261218,
            n_jobs=-1,
            verbose=-1,
        )
        clf_s.fit(Xs_tr, yt_tr, eval_set=[(Xs_va, yt_va)], callbacks=[lgb.early_stopping(25, verbose=False)])
        ps_te = clf_s.predict_proba(Xs_te)[:, 1]
        rb = recall_at_budgets(yt_te, ps_te)
        threshold_sensitivity[label_col] = {
            "test_positive_rate": round(float(yt_te.mean()), 4),
            "roc_auc": round(float(roc_auc_score(yt_te, ps_te)), 4),
            "pr_auc": round(float(average_precision_score(yt_te, ps_te)), 4),
            "recall@10pct": rb["recall@10pct"],
            "recall@20pct": rb["recall@20pct"],
        }

    # Feature importance from LightGBM (gain).
    gains = lgbm.booster_.feature_importance(importance_type="gain")
    gain_total = float(np.sum(gains)) or 1.0
    top_features = sorted(
        [{"feature": col, "gain_share": round(float(g / gain_total), 4)} for col, g in zip(ALL_FEATURE_COLS, gains)],
        key=lambda d: -d["gain_share"],
    )[:12]

    # Distribution drift monitoring: Train vs Future Test era on calibrated scores & top features.
    train_scores = iso_lgb.predict(lgbm.predict_proba(X_train_sub)[:, 1])
    test_scores = iso_lgb.predict(test_lgb)
    ks_stat, ks_p = ks_2samp(train_scores, test_scores)
    score_psi = compute_psi(train_scores, test_scores)

    feature_drift: dict[str, dict[str, float]] = {}
    for col in ("prior_target_delay_rate", "graph_dept_peer_rate", "graph_target_entropy", "graph_svd_cosine", "prior_target_events"):
        ci = ALL_FEATURE_COLS.index(col)
        psi_val = compute_psi(X_train_sub[:, ci], X_test[:, ci])
        k_s, _ = ks_2samp(X_train_sub[:, ci], X_test[:, ci])
        feature_drift[col] = {"psi": round(psi_val, 4), "ks": round(float(k_s), 4)}

    test_full["cal_score"] = test_scores
    test_full["test_quarter"] = pd.qcut(test_full["req_epoch"], q=4, labels=["Q1", "Q2", "Q3", "Q4"])
    by_quarter: dict[str, dict[str, float]] = {}
    for qlabel, qdf in test_full.groupby("test_quarter", observed=True):
        qy = qdf["auth_delay_gt_60s"].to_numpy()
        qs = qdf["cal_score"].to_numpy()
        by_quarter[str(qlabel)] = {
            "rows": int(len(qdf)),
            "positive_rate": round(float(qy.mean()), 4),
            "pr_auc": round(float(average_precision_score(qy, qs)), 4),
            "roc_auc": round(float(roc_auc_score(qy, qs)), 4),
            "psi_vs_train": round(compute_psi(train_scores, qs), 4),
        }

    # Save trained LightGBM + calibrator + real held-out test feature sample for deployed HTTP serving benchmark.
    artifact_dir = study_dir / "data" / "models"
    artifact_dir.mkdir(parents=True, exist_ok=True)
    sample_idx = rng.choice(len(X_test), size=min(2000, len(X_test)), replace=False)
    with (artifact_dir / "risk_model.pkl").open("wb") as f:
        pickle.dump(
            {
                "model": lgbm,
                "calibrator": iso_lgb,
                "feature_cols": ALL_FEATURE_COLS,
                "train_score_ref": train_scores[:20_000].astype(np.float32),
            },
            f,
        )
    np.savez_compressed(
        artifact_dir / "test_feature_sample.npz",
        X=X_test[sample_idx].astype(np.float32),
        y=y_test[sample_idx].astype(np.int32),
    )

    best_model = max(results, key=lambda r: r["pr_auc"])
    payload = {
        "dataset": "UCI Amazon Access Samples v2.0 (Apache Iceberg iam.pit_features, strictly leak-free)",
        "target": "auth_delay_gt_60s (authorization_ts - request_ts > 60s; operational delay proxy, not confirmed human review)",
        "source": "uci_amazon_historical",
        "splits": {
            "train_rows": int(len(train_df)),
            "train_positive_rate": round(float(y_train_all.mean()), 4),
            "val_rows": int(len(val_df)),
            "val_positive_rate": round(float(y_val.mean()), 4),
            "test_rows": int(len(test_df)),
            "test_positive_rate": round(float(y_test.mean()), 4),
        },
        "graph": {**graph.summary(), "fit_seconds": round(graph_fit_sec, 2)},
        "feature_count": len(ALL_FEATURE_COLS),
        "best_model_by_pr_auc": best_model["model"],
        "models": results,
        "tabular_only_ablation": m_lgb_tab,
        "threshold_sensitivity_no_delay_history": threshold_sensitivity,
        "top_features": top_features,
        "drift": {
            "score_psi_train_vs_test": round(score_psi, 4),
            "score_ks_train_vs_test": round(float(ks_stat), 4),
            "score_ks_pvalue": float(ks_p),
            "drift_alert_threshold_psi": 0.20,
            "drift_triggered": bool(score_psi >= 0.20),
            "feature_drift": feature_drift,
            "test_temporal_quarters": by_quarter,
        },
    }

    out_path = study_dir / "results" / "ml_evaluation.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description="Train and evaluate strictly leak-free risk models on UCI Iceberg tables.")
    parser.add_argument("--study-dir", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    out = run_training_and_evaluation(args.study_dir)
    for row in out["models"]:
        print(
            f"{row['model']:22s} ROC={row['roc_auc']:.4f} PR={row['pr_auc']:.4f} "
            f"R@10%={row['recall@10pct']:.4f} R@20%={row['recall@20pct']:.4f} "
            f"ECE={row['ece_calibrated']:.4f}"
        )
    tab = out["tabular_only_ablation"]
    print(f"tabular_only_ablation  ROC={tab['roc_auc']:.4f} PR={tab['pr_auc']:.4f} R@10%={tab['recall@10pct']:.4f}")
    print("threshold_sensitivity:", json.dumps(out["threshold_sensitivity_no_delay_history"], indent=2))


if __name__ == "__main__":
    main()
