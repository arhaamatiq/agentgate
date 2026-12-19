"""Tests for independent verification, verifier falsification audit, identity graph, risk API and DAG."""

from __future__ import annotations

import json
import pickle
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from fastapi.testclient import TestClient

from ml.graph import IdentityResourceGraph
from ml.models import ALL_FEATURE_COLS, compute_psi
from ml.serve import create_app
from pipeline.dags import access_autonomy_dag
from verifier.audit import DEFECT_CLASSES, _solve_reference, run_verifier_audit
from verifier.reference import make_iam_verifier, make_production_verifier
from sandbox.workloads import generate_scenarios, scenarios_fingerprint


def test_independent_verifier_passes_reference_and_rejects_empty_executions() -> None:
    verifier = make_iam_verifier()
    prod_verifier = make_production_verifier()
    scenarios = generate_scenarios(42, seed=101)
    for sc in scenarios:
        pre = sc.initial_directory.snapshot()
        post_env, entries, clock = _solve_reference(sc)
        post = post_env.snapshot()
        rep = verifier.verify(sc.contract, pre, post, entries, clock_ts=clock, authoritative_history=post_env.event_log)
        assert rep.passed, f"{sc.scenario_id} ({sc.category}) failed reference oracle: {rep.reasons}"
        prep = prod_verifier.verify(sc.contract, pre, post, entries, clock_ts=clock)
        assert prep.passed, f"{sc.scenario_id} ({sc.category}) failed production verifier: {prep.reasons}"

        # Empty execution (unchanged directory, zero ledger entries, clock advanced) must fail on every category.
        empty_clock = sc.initial_directory.clock_ts + sc.temp_ttl_hours * 3600.0 + 100.0
        empty_rep = verifier.verify(sc.contract, pre, pre, [], clock_ts=empty_clock, authoritative_history=[])
        assert not empty_rep.passed, f"{sc.scenario_id} ({sc.category}) falsely accepted empty execution"


def test_verifier_audit_catches_all_sixteen_defect_classes() -> None:
    assert len(DEFECT_CLASSES) == 16
    res = run_verifier_audit(cases_per_class=2, empty_audit_workflows=70, seed=2026)
    assert res["reference_false_fails"] == 0
    assert res["independent_false_passes"] == 0
    assert res["independent_mutants_caught"] == len(DEFECT_CLASSES) * 2
    assert res["naive_false_pass_rate"] >= 0.90
    assert res["empty_execution_audit"]["independent_accepted"] == 0
    assert res["all_deterministic"] is True


def test_scenario_fingerprint_covers_faults_and_contracts() -> None:
    s1 = generate_scenarios(10, seed=77)
    s2 = generate_scenarios(10, seed=77)
    assert scenarios_fingerprint(s1) == scenarios_fingerprint(s2)
    # Mutating a single scenario fault schedule must change the fingerprint.
    s2[0].initial_directory.faults.async_delete_delay_calls += 1
    assert scenarios_fingerprint(s1) != scenarios_fingerprint(s2)


def test_identity_resource_graph_peer_and_spectral_features() -> None:
    employees = pd.DataFrame(
        [
            {"person_id": "u1", "person_deptname": "d1", "person_mgr_id": "m1", "person_job_family": "jf1", "person_rollup_1": "r1"},
            {"person_id": "u2", "person_deptname": "d1", "person_mgr_id": "m1", "person_job_family": "jf1", "person_rollup_1": "r1"},
            {"person_id": "u3", "person_deptname": "d1", "person_mgr_id": "m1", "person_job_family": "jf1", "person_rollup_1": "r1"},
            {"person_id": "u4", "person_deptname": "d2", "person_mgr_id": "m2", "person_job_family": "jf2", "person_rollup_1": "r2"},
            {"person_id": "u5", "person_deptname": "d2", "person_mgr_id": "m2", "person_job_family": "jf2", "person_rollup_1": "r2"},
        ]
    )
    train_events = pd.DataFrame(
        [
            {"login": "u1", "target_name": "app_d1", "action": "add_access", "auth_delay_gt_60s": 0},
            {"login": "u2", "target_name": "app_d1", "action": "add_access", "auth_delay_gt_60s": 0},
            {"login": "u3", "target_name": "app_d1", "action": "add_access", "auth_delay_gt_60s": 0},
            {"login": "u4", "target_name": "app_d2", "action": "add_access", "auth_delay_gt_60s": 0},
            {"login": "u5", "target_name": "app_d2", "action": "add_access", "auth_delay_gt_60s": 0},
            {"login": "u4", "target_name": "app_rare", "action": "add_access", "auth_delay_gt_60s": 1},
        ]
    )
    graph = IdentityResourceGraph.fit(employees, train_events, svd_dim=2)
    probe = pd.DataFrame(
        [
            # Normal peer request: u1 asking for d1's common app
            {"login": "u1", "target_name": "app_d1", "person_deptname": "d1", "person_mgr_id": "m1", "person_job_family": "jf1", "person_rollup_1": "r1"},
            # Cross-department anomalous request: u1 asking for d2's rare app
            {"login": "u1", "target_name": "app_rare", "person_deptname": "d1", "person_mgr_id": "m1", "person_job_family": "jf1", "person_rollup_1": "r1"},
        ]
    )
    feats = graph.extract_features(probe)
    assert feats.loc[0, "graph_dept_peer_rate"] > feats.loc[1, "graph_dept_peer_rate"]
    assert feats.loc[1, "graph_peer_anomaly"] > feats.loc[0, "graph_peer_anomaly"]
    assert feats.loc[0, "graph_svd_cosine"] > feats.loc[1, "graph_svd_cosine"]


class _StubBooster:
    def predict(self, x: np.ndarray) -> np.ndarray:
        return np.clip(x[:, 0], 0.0, 1.0)


class _StubModel:
    booster_ = _StubBooster()


class _StubCalibrator:
    def predict(self, vals: list[float]) -> np.ndarray:
        return np.array(vals, dtype=np.float32)


def test_risk_inference_api_contract_and_drift(tmp_path: Path) -> None:
    model_path = tmp_path / "risk_model.pkl"
    bundle = {
        "model": _StubModel(),
        "calibrator": _StubCalibrator(),
        "feature_cols": list(ALL_FEATURE_COLS),
        "train_score_ref": np.linspace(0.02, 0.20, 200, dtype=np.float32),
    }
    with model_path.open("wb") as f:
        pickle.dump(bundle, f)

    app = create_app(model_path)
    client = TestClient(app)

    assert client.get("/healthz").json()["status"] == "ok"

    # Low risk -> no hold, can_grant_authority strictly False.
    low = client.post(
        "/v1/score",
        json={"request_id": "r1", "features": {ALL_FEATURE_COLS[0]: 0.1}, "hold_threshold": 0.65},
    ).json()
    assert low["recommend_hold"] is False
    assert low["can_grant_authority"] is False

    # High risk -> escalates to hold, can_grant_authority still strictly False.
    high = client.post(
        "/v1/score",
        json={"request_id": "r2", "features": {ALL_FEATURE_COLS[0]: 0.9}, "hold_threshold": 0.65},
    ).json()
    assert high["recommend_hold"] is True
    assert high["can_grant_authority"] is False

    # After 55 shifted high-risk requests, drift endpoint alerts.
    for i in range(55):
        client.post(
            "/v1/score",
            json={"request_id": f"d-{i}", "features": {ALL_FEATURE_COLS[0]: 0.85}, "hold_threshold": 0.65},
        )
    drift = client.get("/v1/drift").json()
    assert drift["ready"] is True
    assert drift["drift_alert"] is True
    assert compute_psi(np.zeros(50), np.zeros(50)) < 1e-3


def test_airflow_dag_topology_and_dq_gate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert len(access_autonomy_dag.DAG_TOPOLOGY) == 4
    assert access_autonomy_dag.DAG_TOPOLOGY[0] == ("ingest_uci_amazon_access", "spark_iceberg_etl")
    assert access_autonomy_dag.DAG_TOPOLOGY[-1] == ("train_and_calibrate_models", "drift_and_readiness_check")

    # Verify committed pipeline_manifest passes DQ gate and temporal leakage audit.
    dq = access_autonomy_dag.task_data_quality_gate()
    assert dq["all_gates_passed"] is True
    assert dq["temporal_leakage_audit"]["leakage_audit_passed"] is True

    # Verify failing DQ gate raises RuntimeError.
    bad_dir = tmp_path / "study"
    (bad_dir / "results").mkdir(parents=True)
    (bad_dir / "results" / "pipeline_manifest.json").write_text(
        json.dumps({"data_quality": {"all_gates_passed": False}, "iceberg": {"tables": {"iam.access_events": {"time_travel_verified": True}}}}),
        encoding="utf-8",
    )
    monkeypatch.setattr(access_autonomy_dag, "STUDY_DIR", bad_dir)
    with pytest.raises(RuntimeError, match="Data quality gate failed"):
        access_autonomy_dag.task_data_quality_gate()
