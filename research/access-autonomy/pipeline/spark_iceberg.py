"""Apache Spark + Apache Iceberg ETL, data quality gates and strictly causal PIT features.

Runs a local Apache Spark 3.5 session over the Bronze Parquet tables derived
from the UCI Amazon Access Samples v2.0 corpus:
  1. Parses and validates timestamps, quarantining malformed UCI rows (412 rows
     where an integer ID appears in AUTHORIZATION_DATE).
  2. Joins all 715,651 valid historical access events to the 36,063 employee
     organizational hierarchy records (100% join coverage).
  3. Computes strictly leak-free point-in-time features:
       - Request-count windows use `RANGE BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING`
         on `req_epoch` so same-timestamp sibling events never influence each other.
       - Historical authorization-delay features (`auth_delay_gt_60s`) use an
         exact event-time resolution stream keyed by `auth_epoch + 1`, so a prior
         request's delay outcome is included only after its authorization has
         actually completed strictly before the current request arrives
         (`prior.auth_epoch < current.req_epoch`).
  4. Runs an automated temporal-leakage verification gate against the raw events.
  5. Persists versioned Apache Iceberg v2 tables via a SQLite catalog and
     verifies snapshot time-travel queries.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
from pyiceberg.catalog.sql import SqlCatalog
from pyspark.sql import DataFrame, SparkSession, Window
from pyspark.sql import functions as F


def _ensure_java_home() -> None:
    if os.environ.get("JAVA_HOME"):
        return
    corretto = Path("/Library/Java/JavaVirtualMachines/amazon-corretto-8.jdk/Contents/Home")
    if corretto.exists():
        os.environ["JAVA_HOME"] = str(corretto)


def _create_spark() -> SparkSession:
    _ensure_java_home()
    return (
        SparkSession.builder.appName("agentgate-access-autonomy-etl")
        .master("local[*]")
        .config("spark.driver.memory", "4g")
        .config("spark.sql.shuffle.partitions", "8")
        .config("spark.sql.session.timeZone", "UTC")
        .config("spark.ui.enabled", "false")
        .getOrCreate()
    )


def _resolved_outcome_prefix(
    df: DataFrame,
    key_col: str,
    prefix: str,
) -> DataFrame:
    """Compute strictly causal resolved-outcome counts via exact event-time merge.

    For each query row `i` at `req_epoch`, counts prior events `j` sharing
    `key_col` whose authorization completed strictly before `req_epoch`
    (`j.auth_epoch < i.req_epoch`, i.e., outcome event inserted at `j.auth_epoch + 1`
    with priority 0, query inserted at `i.req_epoch` with priority 1).
    """
    outcomes = df.select(
        F.col(key_col),
        F.lit(None).cast("long").alias("_row_id"),
        (F.col("auth_epoch") + F.lit(1)).alias("_ev_ts"),
        F.lit(0).alias("_is_query"),
        F.lit(1).alias("_d_resolved"),
        F.col("auth_delay_gt_60s").cast("int").alias("_d_delay60"),
    )
    queries = df.select(
        F.col(key_col),
        F.col("_row_id"),
        F.col("req_epoch").alias("_ev_ts"),
        F.lit(1).alias("_is_query"),
        F.lit(0).alias("_d_resolved"),
        F.lit(0).alias("_d_delay60"),
    )
    combined = outcomes.unionByName(queries)
    w = (
        Window.partitionBy(key_col)
        .orderBy(F.col("_ev_ts").asc(), F.col("_is_query").asc())
        .rowsBetween(Window.unboundedPreceding, Window.currentRow)
    )
    return (
        combined.withColumn(f"prior_{prefix}_resolved", F.sum("_d_resolved").over(w))
        .withColumn(f"prior_{prefix}_delayed_60s", F.sum("_d_delay60").over(w))
        .filter(F.col("_is_query") == 1)
        .select("_row_id", f"prior_{prefix}_resolved", f"prior_{prefix}_delayed_60s")
    )


def _audit_temporal_leakage(pit_arrow: pa.Table, sample_size: int = 2000) -> dict[str, Any]:
    """Independently audit strictly causal PIT constraints on a deterministic test sample."""
    df = pit_arrow.select(
        [
            "login",
            "target_name",
            "req_epoch",
            "auth_epoch",
            "auth_delay_gt_60s",
            "temporal_split",
            "prior_login_events",
            "prior_target_events",
            "prior_login_resolved",
            "prior_login_delayed_60s",
            "prior_target_resolved",
            "prior_target_delayed_60s",
        ]
    ).to_pandas()

    test_idx = df.index[df["temporal_split"] == "test"].to_numpy()
    rng = np.random.default_rng(20261218)
    check_idx = rng.choice(test_idx, size=min(sample_size, len(test_idx)), replace=False)

    # Index by login and target_name for fast exact verification.
    by_login = {k: g[["req_epoch", "auth_epoch", "auth_delay_gt_60s"]].to_numpy() for k, g in df.groupby("login", sort=False)}
    by_target = {k: g[["req_epoch", "auth_epoch", "auth_delay_gt_60s"]].to_numpy() for k, g in df.groupby("target_name", sort=False)}

    same_ts_violations = 0
    future_label_violations = 0

    for idx in check_idx:
        row = df.iloc[idx]
        t = int(row["req_epoch"])
        l_arr = by_login[row["login"]]
        t_arr = by_target[row["target_name"]]

        exp_l_events = int(np.sum(l_arr[:, 0] < t))
        exp_t_events = int(np.sum(t_arr[:, 0] < t))
        if int(row["prior_login_events"]) != exp_l_events or int(row["prior_target_events"]) != exp_t_events:
            same_ts_violations += 1

        exp_l_res = int(np.sum(l_arr[:, 1] < t))
        exp_l_del = int(np.sum((l_arr[:, 1] < t) & (l_arr[:, 2] == 1)))
        exp_t_res = int(np.sum(t_arr[:, 1] < t))
        exp_t_del = int(np.sum((t_arr[:, 1] < t) & (t_arr[:, 2] == 1)))
        if (
            int(row["prior_login_resolved"]) != exp_l_res
            or int(row["prior_login_delayed_60s"]) != exp_l_del
            or int(row["prior_target_resolved"]) != exp_t_res
            or int(row["prior_target_delayed_60s"]) != exp_t_del
        ):
            future_label_violations += 1

    return {
        "audited_test_rows": int(len(check_idx)),
        "same_timestamp_leak_violations": same_ts_violations,
        "unobservable_label_leak_violations": future_label_violations,
        "leakage_audit_passed": (same_ts_violations == 0 and future_label_violations == 0),
    }


def _write_iceberg_tables(
    warehouse_dir: Path,
    employees_dir: Path,
    edges_dir: Path,
    silver_events_dir: Path,
    pit_features_dir: Path,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Write versioned Apache Iceberg v2 tables, audit PIT causality and verify time-travel."""
    warehouse_dir.mkdir(parents=True, exist_ok=True)
    db_path = warehouse_dir / "iceberg.db"
    if db_path.exists():
        db_path.unlink()
    tables_root = warehouse_dir / "tables"
    if tables_root.exists():
        shutil.rmtree(tables_root)
    tables_root.mkdir(parents=True, exist_ok=True)

    catalog = SqlCatalog(
        "access_autonomy",
        **{
            "uri": f"sqlite:///{db_path}",
            "warehouse": f"file://{tables_root}",
        },
    )
    catalog.create_namespace("iam")

    def read_spark_dir(p: Path) -> pa.Table:
        files = sorted(p.glob("*.parquet"))
        tbl = pa.concat_tables([pq.read_table(f) for f in files])
        new_fields = []
        changed = False
        for field in tbl.schema:
            if pa.types.is_timestamp(field.type) and field.type.unit == "ns":
                new_fields.append(pa.field(field.name, pa.timestamp("us", tz=field.type.tz), nullable=field.nullable))
                changed = True
            else:
                new_fields.append(field)
        return tbl.cast(pa.schema(new_fields)) if changed else tbl

    emp_arrow = read_spark_dir(employees_dir)
    t_emp = catalog.create_table("iam.employees", schema=emp_arrow.schema)
    t_emp.append(emp_arrow)

    edges_arrow = read_spark_dir(edges_dir)
    t_edges = catalog.create_table("iam.entitlement_edges", schema=edges_arrow.schema)
    t_edges.append(edges_arrow)

    events_arrow = read_spark_dir(silver_events_dir)
    era_col = events_arrow.column("temporal_split")
    early_mask = pa.compute.is_in(era_col, value_set=pa.array(["train", "val"]))
    late_mask = pa.compute.equal(era_col, "test")
    events_early = events_arrow.filter(early_mask)
    events_late = events_arrow.filter(late_mask)

    t_events = catalog.create_table("iam.access_events", schema=events_arrow.schema)
    t_events.append(events_early)
    snap1_id = t_events.current_snapshot().snapshot_id
    t_events.append(events_late)
    snap2_id = t_events.current_snapshot().snapshot_id

    snap1_count = len(t_events.scan(snapshot_id=snap1_id).to_arrow())
    snap2_count = len(t_events.scan(snapshot_id=snap2_id).to_arrow())
    assert snap1_count == len(events_early), f"time-travel mismatch: {snap1_count} vs {len(events_early)}"
    assert snap2_count == len(events_arrow), f"head snapshot mismatch: {snap2_count} vs {len(events_arrow)}"

    pit_arrow = read_spark_dir(pit_features_dir)
    leakage_audit = _audit_temporal_leakage(pit_arrow, sample_size=2000)
    assert leakage_audit["leakage_audit_passed"], f"temporal leakage detected: {leakage_audit}"

    t_pit = catalog.create_table("iam.pit_features", schema=pit_arrow.schema)
    t_pit.append(pit_arrow)

    iceberg_info = {
        "catalog_uri": f"sqlite:///{db_path.name}",
        "format_version": 2,
        "tables": {
            "iam.employees": {
                "rows": len(emp_arrow),
                "snapshot_id": int(t_emp.current_snapshot().snapshot_id),
                "snapshots": len(list(t_emp.metadata.snapshots)),
            },
            "iam.entitlement_edges": {
                "rows": len(edges_arrow),
                "snapshot_id": int(t_edges.current_snapshot().snapshot_id),
                "snapshots": len(list(t_edges.metadata.snapshots)),
            },
            "iam.access_events": {
                "rows": snap2_count,
                "snapshot_1_id": int(snap1_id),
                "snapshot_1_rows": snap1_count,
                "snapshot_2_id": int(snap2_id),
                "snapshot_2_rows": snap2_count,
                "snapshots": len(list(t_events.metadata.snapshots)),
                "time_travel_verified": True,
            },
            "iam.pit_features": {
                "rows": len(pit_arrow),
                "snapshot_id": int(t_pit.current_snapshot().snapshot_id),
                "snapshots": len(list(t_pit.metadata.snapshots)),
            },
        },
    }
    return iceberg_info, leakage_audit


def run_spark_iceberg_etl(study_dir: Path) -> dict[str, Any]:
    bronze_dir = study_dir / "data" / "bronze"
    silver_dir = study_dir / "data" / "silver"
    warehouse_dir = study_dir / "warehouse"
    silver_dir.mkdir(parents=True, exist_ok=True)

    spark = _create_spark()
    spark.sparkContext.setLogLevel("ERROR")
    try:
        raw_events = spark.read.parquet(str(bronze_dir / "access_events.parquet"))
        employees = spark.read.parquet(str(bronze_dir / "employees.parquet"))
        edges = spark.read.parquet(str(bronze_dir / "entitlement_edges.parquet"))

        raw_count = raw_events.count()

        parsed = (
            raw_events.withColumn("request_ts", F.to_timestamp("request_date_raw", "yyyy-MM-dd HH:mm:ss"))
            .withColumn("auth_ts", F.to_timestamp("authorization_date_raw", "yyyy-MM-dd HH:mm:ss"))
            .withColumn("req_epoch", F.unix_timestamp("request_ts").cast("long"))
            .withColumn("auth_epoch", F.unix_timestamp("auth_ts").cast("long"))
            .withColumn("auth_delay_sec", (F.col("auth_epoch") - F.col("req_epoch")).cast("double"))
            .withColumn(
                "is_valid_ts",
                F.col("request_ts").isNotNull() & F.col("auth_ts").isNotNull() & (F.col("auth_delay_sec") >= 0),
            )
        )

        quarantined_count = parsed.filter(~F.col("is_valid_ts")).count()
        valid_events = parsed.filter(F.col("is_valid_ts")).drop("is_valid_ts", "request_date_raw", "authorization_date_raw")
        valid_count = valid_events.count()

        # Join historical access events to employee org hierarchy and label multiple delay thresholds.
        joined = (
            valid_events.join(
                employees.select(
                    F.col("person_id").alias("login"),
                    "person_deptname",
                    "person_mgr_id",
                    "person_job_family",
                    "person_job_code",
                    "person_business_title",
                    "person_company",
                    "person_location",
                    "person_rollup_1",
                    "person_rollup_2",
                    "person_rollup_3",
                ),
                on="login",
                how="left",
            )
            .withColumn("_row_id", F.monotonically_increasing_id())
            .withColumn("is_remove", F.when(F.col("action") == "remove_access", 1).otherwise(0))
            .withColumn("auth_delay_gt_30s", F.when(F.col("auth_delay_sec") > 30.0, 1).otherwise(0))
            .withColumn("auth_delay_gt_60s", F.when(F.col("auth_delay_sec") > 60.0, 1).otherwise(0))
            .withColumn("auth_delay_gt_300s", F.when(F.col("auth_delay_sec") > 300.0, 1).otherwise(0))
            .withColumn("auth_delay_gt_3600s", F.when(F.col("auth_delay_sec") > 3600.0, 1).otherwise(0))
        )

        # Deterministic chronological 60/20/20 temporal split (strictly by req_epoch).
        q60, q80 = joined.approxQuantile("req_epoch", [0.60, 0.80], 0.0005)
        joined = joined.withColumn(
            "temporal_split",
            F.when(F.col("req_epoch") <= F.lit(int(q60)), F.lit("train"))
            .when(F.col("req_epoch") <= F.lit(int(q80)), F.lit("val"))
            .otherwise(F.lit("test")),
        ).cache()

        # 1. Strictly earlier request windows (`RANGE BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING`
        #    on req_epoch, excluding same-timestamp sibling events).
        w_login = Window.partitionBy("login").orderBy("req_epoch").rangeBetween(Window.unboundedPreceding, -1)
        w_target = Window.partitionBy("target_name").orderBy("req_epoch").rangeBetween(Window.unboundedPreceding, -1)
        w_dept_target = Window.partitionBy("person_deptname", "target_name").orderBy("req_epoch").rangeBetween(Window.unboundedPreceding, -1)
        w_mgr_target = Window.partitionBy("person_mgr_id", "target_name").orderBy("req_epoch").rangeBetween(Window.unboundedPreceding, -1)
        w_jf_target = Window.partitionBy("person_job_family", "target_name").orderBy("req_epoch").rangeBetween(Window.unboundedPreceding, -1)
        w_pair = Window.partitionBy("login", "target_name").orderBy("req_epoch").rangeBetween(Window.unboundedPreceding, -1)

        # 2. Resolved outcome streams (prior.auth_epoch < current.req_epoch to avoid
        #    exposing future delay labels before authorization completes).
        login_res = _resolved_outcome_prefix(joined, "login", "login")
        target_res = _resolved_outcome_prefix(joined, "target_name", "target")

        pit = (
            joined.withColumn("prior_login_events", F.coalesce(F.count(F.lit(1)).over(w_login), F.lit(0)))
            .withColumn("prior_login_removes", F.coalesce(F.sum("is_remove").over(w_login), F.lit(0)))
            .withColumn("prior_target_events", F.coalesce(F.count(F.lit(1)).over(w_target), F.lit(0)))
            .withColumn("prior_target_removes", F.coalesce(F.sum("is_remove").over(w_target), F.lit(0)))
            .withColumn("prior_dept_target_events", F.coalesce(F.count(F.lit(1)).over(w_dept_target), F.lit(0)))
            .withColumn("prior_mgr_target_events", F.coalesce(F.count(F.lit(1)).over(w_mgr_target), F.lit(0)))
            .withColumn("prior_jf_target_events", F.coalesce(F.count(F.lit(1)).over(w_jf_target), F.lit(0)))
            .withColumn("prior_pair_events", F.coalesce(F.count(F.lit(1)).over(w_pair), F.lit(0)))
            .withColumn("prev_strict_req_epoch", F.max("req_epoch").over(w_login))
            .withColumn(
                "sec_since_prev_login_req",
                F.coalesce((F.col("req_epoch") - F.col("prev_strict_req_epoch")).cast("double"), F.lit(-1.0)),
            )
            .withColumn("req_hour", F.hour("request_ts"))
            .withColumn("req_dow", F.dayofweek("request_ts"))
            .join(login_res, on="_row_id", how="left")
            .join(target_res, on="_row_id", how="left")
            .withColumn("prior_login_resolved", F.coalesce(F.col("prior_login_resolved"), F.lit(0)))
            .withColumn("prior_login_delayed_60s", F.coalesce(F.col("prior_login_delayed_60s"), F.lit(0)))
            .withColumn("prior_target_resolved", F.coalesce(F.col("prior_target_resolved"), F.lit(0)))
            .withColumn("prior_target_delayed_60s", F.coalesce(F.col("prior_target_delayed_60s"), F.lit(0)))
            .withColumn(
                "prior_target_delay_rate",
                (F.col("prior_target_delayed_60s") + F.lit(0.1)) / (F.col("prior_target_resolved") + F.lit(1.0)),
            )
            .withColumn(
                "prior_login_delay_rate",
                (F.col("prior_login_delayed_60s") + F.lit(0.1)) / (F.col("prior_login_resolved") + F.lit(1.0)),
            )
            .withColumn(
                "dept_target_share",
                (F.col("prior_dept_target_events") + F.lit(0.5)) / (F.col("prior_target_events") + F.lit(1.0)),
            )
            .withColumn(
                "mgr_target_share",
                (F.col("prior_mgr_target_events") + F.lit(0.5)) / (F.col("prior_target_events") + F.lit(1.0)),
            )
            .withColumn(
                "jf_target_share",
                (F.col("prior_jf_target_events") + F.lit(0.5)) / (F.col("prior_target_events") + F.lit(1.0)),
            )
            .drop("prev_strict_req_epoch", "_row_id")
        )

        # Data quality gate metrics.
        null_org_joins = joined.filter(F.col("person_deptname").isNull()).count()
        unique_logins = joined.select("login").distinct().count()
        unique_targets = joined.select("target_name").distinct().count()
        unique_depts = employees.select("person_deptname").distinct().count()
        unique_jfs = employees.select("person_job_family").distinct().count()
        delay_rates = {
            "gt_30s": round(joined.filter(F.col("auth_delay_gt_30s") == 1).count() / max(valid_count, 1), 6),
            "gt_60s": round(joined.filter(F.col("auth_delay_gt_60s") == 1).count() / max(valid_count, 1), 6),
            "gt_300s": round(joined.filter(F.col("auth_delay_gt_300s") == 1).count() / max(valid_count, 1), 6),
            "gt_3600s": round(joined.filter(F.col("auth_delay_gt_3600s") == 1).count() / max(valid_count, 1), 6),
        }
        remove_count = joined.filter(F.col("is_remove") == 1).count()
        split_counts = {
            row["temporal_split"]: int(row["count"])
            for row in joined.groupBy("temporal_split").count().collect()
        }

        dq_checks = {
            "raw_rows_loaded": raw_count,
            "malformed_timestamp_rows_quarantined": quarantined_count,
            "valid_rows_promoted": valid_count,
            "org_hierarchy_join_nulls": null_org_joins,
            "org_hierarchy_join_coverage": round(1.0 - (null_org_joins / max(valid_count, 1)), 6),
            "distinct_logins": unique_logins,
            "distinct_targets": unique_targets,
            "distinct_departments": unique_depts,
            "distinct_job_families": unique_jfs,
            "auth_delay_rates": delay_rates,
            "remove_action_rate": round(remove_count / max(valid_count, 1), 6),
            "temporal_split_counts": split_counts,
            "temporal_cutoffs_epoch": {"train_end": int(q60), "val_end": int(q80)},
            "all_gates_passed": (null_org_joins == 0 and valid_count > 700_000 and quarantined_count == 412),
        }
        assert dq_checks["all_gates_passed"], f"Data quality gate failed: {dq_checks}"

        emp_out = silver_dir / "employees"
        edges_out = silver_dir / "entitlement_edges"
        events_out = silver_dir / "access_events"
        pit_out = silver_dir / "pit_features"

        employees.coalesce(1).write.mode("overwrite").parquet(str(emp_out))
        edges.coalesce(4).write.mode("overwrite").parquet(str(edges_out))
        joined.drop("_row_id").coalesce(2).write.mode("overwrite").parquet(str(events_out))
        pit.coalesce(2).write.mode("overwrite").parquet(str(pit_out))
        spark_version = spark.version
    finally:
        spark.stop()

    iceberg_info, leakage_audit = _write_iceberg_tables(warehouse_dir, emp_out, edges_out, events_out, pit_out)
    dq_checks["temporal_leakage_audit"] = leakage_audit
    dq_checks["all_gates_passed"] = bool(dq_checks["all_gates_passed"] and leakage_audit["leakage_audit_passed"])

    manifest = {
        "spark_version": spark_version,
        "source": "uci_amazon_historical",
        "target_definition": "auth_delay_gt_60s (authorization_ts - request_ts > 60s; operational delay proxy, not confirmed human review)",
        "data_quality": dq_checks,
        "iceberg": iceberg_info,
    }
    out_manifest = study_dir / "results" / "pipeline_manifest.json"
    out_manifest.parent.mkdir(parents=True, exist_ok=True)
    out_manifest.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description="Run leak-free Spark + Iceberg ETL over UCI Amazon Access data.")
    parser.add_argument("--study-dir", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    res = run_spark_iceberg_etl(args.study_dir)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
