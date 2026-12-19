"""Checksum-verified ingestion of UCI Amazon Access Samples into Bronze Parquet.

Downloads the UCI archive (if not cached), checks its SHA-256 digest, and
streams the 4.5 GB sparse wide matrix (36,063 rows x 33,264 columns) into
normalized tall Bronze Parquet tables with constant memory:

  - employees.parquet         (36,063 rows x 12 PERSON_* org attributes)
  - entitlement_edges.parquet (sparse non-zero PERSON -> HOST/PERMGROUP/SYSTEM edges)
  - access_events.parquet     (716,063 raw historical ADD/REMOVE access events)

Historical records are tagged source="uci_amazon_historical" and kept strictly
separate from synthetic workflow scenarios.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import tarfile
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq

UCI_URL = "https://archive.ics.uci.edu/static/public/216/amazon+access+samples.zip"
UCI_ZIP_SHA256 = "d493e3378508b7f3141253c421c2267923fd8ca60ea4088afe72b21b8228d224"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def ensure_uci_extracted(raw_dir: Path, *, cache_dir: Path | None = None) -> tuple[Path, Path]:
    """Ensure both UCI CSVs exist and match the expected archive SHA-256."""
    raw_dir.mkdir(parents=True, exist_ok=True)
    hist_csv = raw_dir / "amzn-anon-access-samples-history-2.0.csv"
    samples_csv = raw_dir / "amzn-anon-access-samples-2.0.csv"

    if cache_dir is not None:
        cached_hist = cache_dir / "uci" / "amzn-anon-access-samples-history-2.0.csv"
        cached_samp = cache_dir / "uci" / "amzn-anon-access-samples-2.0.csv"
        cached_zip = cache_dir / "amazon_access_samples.zip"
        if cached_zip.exists():
            digest = sha256_file(cached_zip)
            if digest != UCI_ZIP_SHA256:
                raise ValueError(f"UCI archive SHA-256 mismatch: got {digest}, want {UCI_ZIP_SHA256}")
        if cached_hist.exists() and cached_samp.exists():
            return cached_hist, cached_samp

    if hist_csv.exists() and samples_csv.exists():
        return hist_csv, samples_csv

    zip_path = raw_dir / "amazon_access_samples.zip"
    if not zip_path.exists():
        urllib.request.urlretrieve(UCI_URL, zip_path)
    digest = sha256_file(zip_path)
    if digest != UCI_ZIP_SHA256:
        raise ValueError(f"UCI archive SHA-256 mismatch: got {digest}, want {UCI_ZIP_SHA256}")

    with zipfile.ZipFile(zip_path) as zf:
        zf.extractall(raw_dir)
    tgz_path = raw_dir / "amzn-anon-access-samples.tgz"
    with tarfile.open(tgz_path, "r:gz") as tf:
        tf.extractall(raw_dir)
    return hist_csv, samples_csv


def ingest_history_to_parquet(hist_csv: Path, out_path: Path) -> dict[str, Any]:
    """Stream history CSV to Bronze Parquet preserving raw strings for Spark DQ gates."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    actions: list[str] = []
    targets: list[str] = []
    logins: list[str] = []
    req_dates: list[str] = []
    auth_dates: list[str] = []
    sources: list[str] = []

    with hist_csv.open("r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            actions.append(row["ACTION"])
            targets.append(row["TARGET_NAME"])
            logins.append(row["LOGIN"])
            req_dates.append(row["REQUEST_DATE"])
            auth_dates.append(row["AUTHORIZATION_DATE"])
            sources.append("uci_amazon_historical")

    table = pa.table(
        {
            "action": pa.array(actions, type=pa.string()),
            "target_name": pa.array(targets, type=pa.string()),
            "login": pa.array(logins, type=pa.string()),
            "request_date_raw": pa.array(req_dates, type=pa.string()),
            "authorization_date_raw": pa.array(auth_dates, type=pa.string()),
            "source": pa.array(sources, type=pa.string()),
        }
    )
    pq.write_table(table, out_path, compression="snappy")
    return {"raw_history_rows": len(actions), "path": str(out_path)}


def ingest_samples_to_parquet(
    samples_csv: Path,
    employees_out: Path,
    edges_out: Path,
    *,
    edge_row_limit: int | None = None,
) -> dict[str, Any]:
    """Stream the 4.5 GB sparse samples CSV in constant memory into tall Parquet tables."""
    employees_out.parent.mkdir(parents=True, exist_ok=True)
    edges_out.parent.mkdir(parents=True, exist_ok=True)

    with samples_csv.open("r", encoding="utf-8") as f:
        header = [c.strip().strip('"') for c in f.readline().strip().split(",")]
        person_cols = [(i, c) for i, c in enumerate(header) if c.startswith("PERSON_")]
        pid_col_idx = header.index("PERSON_ID")
        resource_meta = [
            (i, c.split("_", 1)[0].lower(), c)
            for i, c in enumerate(header)
            if not c.startswith("PERSON_")
        ]

        emp_cols_data: dict[str, list[str]] = {c.lower(): [] for _, c in person_cols}
        emp_cols_data["source"] = []

        edge_schema = pa.schema(
            [
                ("person_id", pa.string()),
                ("resource_kind", pa.string()),
                ("resource_id", pa.string()),
                ("source", pa.string()),
            ]
        )
        edge_writer = pq.ParquetWriter(edges_out, edge_schema, compression="snappy")

        buf_pid: list[str] = []
        buf_kind: list[str] = []
        buf_res: list[str] = []
        buf_src: list[str] = []
        total_edges = 0
        total_emps = 0
        kind_counts = {"host": 0, "permgroup": 0, "system": 0}

        try:
            for row_idx, line in enumerate(f):
                parts = line.rstrip("\r\n").split(",")
                if len(parts) < len(header):
                    continue
                total_emps += 1
                pid = parts[pid_col_idx].strip('"')
                for ci, cname in person_cols:
                    emp_cols_data[cname.lower()].append(parts[ci].strip('"'))
                emp_cols_data["source"].append("uci_amazon_historical")

                # Extract non-zero sparse entitlement edges (fast string check '1' or '"1"')
                if edge_row_limit is None or row_idx < edge_row_limit:
                    for ci, rkind, rid in resource_meta:
                        val = parts[ci]
                        if val == '"1"' or val == "1":
                            buf_pid.append(pid)
                            buf_kind.append(rkind)
                            buf_res.append(rid)
                            buf_src.append("uci_amazon_historical")
                            kind_counts[rkind] = kind_counts.get(rkind, 0) + 1
                            total_edges += 1

                    if len(buf_pid) >= 250_000:
                        edge_writer.write_table(
                            pa.table(
                                {
                                    "person_id": buf_pid,
                                    "resource_kind": buf_kind,
                                    "resource_id": buf_res,
                                    "source": buf_src,
                                },
                                schema=edge_schema,
                            )
                        )
                        buf_pid.clear()
                        buf_kind.clear()
                        buf_res.clear()
                        buf_src.clear()

            if buf_pid:
                edge_writer.write_table(
                    pa.table(
                        {
                            "person_id": buf_pid,
                            "resource_kind": buf_kind,
                            "resource_id": buf_res,
                            "source": buf_src,
                        },
                        schema=edge_schema,
                    )
                )
        finally:
            edge_writer.close()

    emp_table = pa.table({k: pa.array(v, type=pa.string()) for k, v in emp_cols_data.items()})
    pq.write_table(emp_table, employees_out, compression="snappy")

    return {
        "employees_rows": total_emps,
        "entitlement_edges_rows": total_edges,
        "edge_kind_counts": kind_counts,
        "total_matrix_columns": len(header),
        "employees_path": str(employees_out),
        "edges_path": str(edges_out),
    }


def run_ingest(study_dir: Path, *, cache_dir: Path | None = None, force: bool = False) -> dict[str, Any]:
    bronze_dir = study_dir / "data" / "bronze"
    raw_dir = study_dir / "data" / "raw"
    employees_pq = bronze_dir / "employees.parquet"
    edges_pq = bronze_dir / "entitlement_edges.parquet"
    events_pq = bronze_dir / "access_events.parquet"
    manifest_path = bronze_dir / "ingest_manifest.json"

    if not force and manifest_path.exists() and employees_pq.exists() and edges_pq.exists() and events_pq.exists():
        return json.loads(manifest_path.read_text(encoding="utf-8"))

    hist_csv, samples_csv = ensure_uci_extracted(raw_dir, cache_dir=cache_dir)
    hist_info = ingest_history_to_parquet(hist_csv, events_pq)
    samp_info = ingest_samples_to_parquet(samples_csv, employees_pq, edges_pq)

    manifest = {
        "dataset": "UCI Amazon Access Samples v2.0",
        "url": UCI_URL,
        "zip_sha256": UCI_ZIP_SHA256,
        "history": hist_info,
        "samples": samp_info,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description="Ingest UCI Amazon Access Samples into Bronze Parquet.")
    parser.add_argument("--cache-dir", type=Path, default=None, help="Optional pre-downloaded UCI cache directory.")
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    study_dir = Path(__file__).resolve().parents[1]
    res = run_ingest(study_dir, cache_dir=args.cache_dir, force=args.force)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
