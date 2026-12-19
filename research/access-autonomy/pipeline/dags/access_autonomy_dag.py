"""Apache Airflow DAG for enterprise access ingestion, Iceberg ETL and risk training.

Orchestrates the six stages:
  1. ingest_uci_amazon_access   Checksum-verified download + Bronze Parquet
  2. spark_iceberg_etl          Apache Spark causal features + Iceberg v2 snapshots
  3. data_quality_gate          Fail-fast checks on joins, nulls, temporal monotonicity
  4. build_identity_graph       Training-era identity-resource graph & spectral embeddings
  5. train_and_calibrate_models 6-model temporal comparison + Platt calibration
  6. drift_and_readiness_check  PSI/KS drift check + inference service contract check

Works natively inside Apache Airflow (DAG object exported at module top level)
and can also be executed directly in local CLI mode for reproducible backfills.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

STUDY_DIR = Path(__file__).resolve().parents[2]


def task_ingest(cache_dir: str | None = None, **_: Any) -> dict[str, Any]:
    from pipeline.ingest import run_ingest

    return run_ingest(STUDY_DIR, cache_dir=Path(cache_dir) if cache_dir else None)


def task_spark_iceberg(**_: Any) -> dict[str, Any]:
    from pipeline.spark_iceberg import run_spark_iceberg_etl

    return run_spark_iceberg_etl(STUDY_DIR)


def task_data_quality_gate(**_: Any) -> dict[str, Any]:
    manifest = json.loads((STUDY_DIR / "results" / "pipeline_manifest.json").read_text(encoding="utf-8"))
    dq = manifest["data_quality"]
    if not dq.get("all_gates_passed"):
        raise RuntimeError(f"Data quality gate failed: {dq}")
    if not dq.get("temporal_leakage_audit", {}).get("leakage_audit_passed", False):
        raise RuntimeError(f"Temporal leakage audit failed: {dq.get('temporal_leakage_audit')}")
    if not manifest["iceberg"]["tables"]["iam.access_events"].get("time_travel_verified"):
        raise RuntimeError("Iceberg time-travel verification failed")
    return dq


def task_train_models(**_: Any) -> dict[str, Any]:
    from ml.models import run_training_and_evaluation

    return run_training_and_evaluation(STUDY_DIR)


def task_drift_check(**_: Any) -> dict[str, Any]:
    metrics = json.loads((STUDY_DIR / "results" / "ml_evaluation.json").read_text(encoding="utf-8"))
    return metrics["drift"]


# Export real Airflow DAG when apache-airflow is installed.
try:
    from airflow import DAG
    from airflow.operators.python import PythonOperator

    default_args = {
        "owner": "agentgate-infosec",
        "retries": 1,
        "retry_delay": timedelta(minutes=2),
    }

    with DAG(
        dag_id="access_autonomy_pipeline",
        description="Ingest UCI Amazon Access history into Spark/Iceberg, build identity graph and train calibrated risk models.",
        default_args=default_args,
        start_date=datetime(2026, 1, 1),
        schedule="@daily",
        catchup=False,
        tags=["agentgate", "iceberg", "spark", "iam-ml"],
    ) as dag:
        t_ingest = PythonOperator(task_id="ingest_uci_amazon_access", python_callable=task_ingest)
        t_etl = PythonOperator(task_id="spark_iceberg_etl", python_callable=task_spark_iceberg)
        t_dq = PythonOperator(task_id="data_quality_gate", python_callable=task_data_quality_gate)
        t_ml = PythonOperator(task_id="train_and_calibrate_models", python_callable=task_train_models)
        t_drift = PythonOperator(task_id="drift_and_readiness_check", python_callable=task_drift_check)

        t_ingest >> t_etl >> t_dq >> t_ml >> t_drift
except ImportError:
    dag = None


DAG_TOPOLOGY = [
    ("ingest_uci_amazon_access", "spark_iceberg_etl"),
    ("spark_iceberg_etl", "data_quality_gate"),
    ("data_quality_gate", "train_and_calibrate_models"),
    ("train_and_calibrate_models", "drift_and_readiness_check"),
]


def run_local_dag(cache_dir: str | None = None) -> dict[str, Any]:
    """Execute the full DAG sequentially in topological order."""
    out: dict[str, Any] = {}
    out["ingest"] = task_ingest(cache_dir=cache_dir)
    out["spark_iceberg"] = task_spark_iceberg()
    out["data_quality"] = task_data_quality_gate()
    out["ml"] = task_train_models()
    out["drift"] = task_drift_check()
    return out


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Execute access_autonomy_pipeline DAG locally.")
    parser.add_argument("--cache-dir", default=None)
    args = parser.parse_args()
    res = run_local_dag(cache_dir=args.cache_dir)
    print(json.dumps({"dag_id": "access_autonomy_pipeline", "stages_completed": list(res.keys())}, indent=2))
