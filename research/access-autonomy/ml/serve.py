"""Low-latency FastAPI risk inference and drift monitoring service.

Serves calibrated risk scores from the trained LightGBM + identity-graph model.
Enforces the monotonic scrutiny invariant in its response contract:
`can_grant_authority` is always False; scores can only escalate a call to human
review (`recommend_hold`), never permit an action AgentGate blocked.

Benchmark mode runs a deployed Uvicorn HTTP server on loopback and issues
real held-out UCI test feature vectors sequentially and under concurrent HTTP load.
"""

from __future__ import annotations

import concurrent.futures
import json
import pickle
import socket
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

import httpx
import numpy as np
import uvicorn
from fastapi import FastAPI
from pydantic import BaseModel, Field

from ml.models import ALL_FEATURE_COLS, compute_psi


class ScoreRequest(BaseModel):
    request_id: str = ""
    features: dict[str, float] = Field(default_factory=dict)
    hold_threshold: float = 0.65


class ScoreResponse(BaseModel):
    request_id: str
    raw_score: float
    calibrated_risk: float
    recommend_hold: bool
    can_grant_authority: bool = False
    latency_ms: float


def create_app(model_path: Path) -> FastAPI:
    with model_path.open("rb") as f:
        bundle = pickle.load(f)

    model = bundle["model"]
    calibrator = bundle["calibrator"]
    feature_cols: list[str] = bundle["feature_cols"]
    ref_scores: np.ndarray = bundle["train_score_ref"]
    recent_scores: deque[float] = deque(maxlen=5000)

    app = FastAPI(title="AgentGate IAM Risk Inference Service", version="1.0.0")

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {"status": "ok", "features": len(feature_cols), "scored_requests": len(recent_scores)}

    @app.post("/v1/score", response_model=ScoreResponse)
    def score(req: ScoreRequest) -> ScoreResponse:
        t0 = time.perf_counter()
        vec = np.array([[float(req.features.get(c, 0.0)) for c in feature_cols]], dtype=np.float32)
        raw = float(model.booster_.predict(vec)[0])
        cal = float(calibrator.predict([raw])[0])
        recent_scores.append(cal)
        lat_ms = (time.perf_counter() - t0) * 1000.0
        return ScoreResponse(
            request_id=req.request_id,
            raw_score=round(raw, 6),
            calibrated_risk=round(cal, 6),
            recommend_hold=bool(cal >= req.hold_threshold),
            can_grant_authority=False,
            latency_ms=round(lat_ms, 3),
        )

    @app.get("/v1/drift")
    def drift() -> dict[str, Any]:
        if len(recent_scores) < 50:
            return {"ready": False, "samples": len(recent_scores), "psi": None}
        psi = compute_psi(ref_scores, np.array(recent_scores, dtype=np.float32))
        return {
            "ready": True,
            "samples": len(recent_scores),
            "psi": round(psi, 4),
            "drift_alert": bool(psi >= 0.20),
        }

    return app


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _load_real_test_payloads(study_dir: Path, n_requests: int) -> tuple[list[dict[str, Any]], str]:
    sample_path = study_dir / "data" / "models" / "test_feature_sample.npz"
    if sample_path.exists():
        data = np.load(sample_path)
        X = data["X"]
        payloads = [
            {
                "request_id": f"uci-test-{i}",
                "features": {col: float(X[i % len(X), j]) for j, col in enumerate(ALL_FEATURE_COLS)},
                "hold_threshold": 0.65,
            }
            for i in range(n_requests)
        ]
        return payloads, "real_uci_heldout_test_vectors"
    rng = np.random.default_rng(20261218)
    payloads = [
        {
            "request_id": f"fallback-{i}",
            "features": {c: float(rng.uniform(0.0, 2.0)) for c in ALL_FEATURE_COLS},
            "hold_threshold": 0.65,
        }
        for i in range(n_requests)
    ]
    return payloads, "synthetic_fallback"


def benchmark_inference_api(study_dir: Path, n_requests: int = 1000) -> dict[str, Any]:
    """Measure real deployed Uvicorn HTTP /v1/score latency on real held-out UCI test vectors."""
    model_path = study_dir / "data" / "models" / "risk_model.pkl"
    app = create_app(model_path)
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error", access_log=False)
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    try:
        ready = False
        for _ in range(100):
            try:
                r = httpx.get(f"{base_url}/healthz", timeout=0.5)
                if r.status_code == 200:
                    ready = True
                    break
            except Exception:
                time.sleep(0.05)
        assert ready, "uvicorn risk inference server failed to start"

        payloads, source_desc = _load_real_test_payloads(study_dir, n_requests)

        # Warmup
        with httpx.Client(base_url=base_url, timeout=5.0) as client:
            for p in payloads[:30]:
                r = client.post("/v1/score", json=p)
                assert r.status_code == 200

            # 1. Sequential deployed HTTP benchmark (concurrency = 1)
            seq_e2e: list[float] = []
            seq_mod: list[float] = []
            t_start = time.perf_counter()
            for p in payloads:
                t0 = time.perf_counter()
                r = client.post("/v1/score", json=p)
                dt = (time.perf_counter() - t0) * 1000.0
                assert r.status_code == 200
                body = r.json()
                assert body["can_grant_authority"] is False
                seq_e2e.append(dt)
                seq_mod.append(float(body["latency_ms"]))
            seq_elapsed = time.perf_counter() - t_start
            drift_res = client.get("/v1/drift").json()

        # 2. Concurrent deployed HTTP benchmark (concurrency = 8)
        def worker(chunk: list[dict[str, Any]]) -> list[float]:
            lats: list[float] = []
            with httpx.Client(base_url=base_url, timeout=10.0) as c:
                for p in chunk:
                    t0 = time.perf_counter()
                    r = c.post("/v1/score", json=p)
                    dt = (time.perf_counter() - t0) * 1000.0
                    assert r.status_code == 200
                    assert r.json()["can_grant_authority"] is False
                    lats.append(dt)
            return lats

        concurrency = 8
        chunks = [payloads[i::concurrency] for i in range(concurrency)]
        t_c0 = time.perf_counter()
        conc_e2e: list[float] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
            for res in pool.map(worker, chunks):
                conc_e2e.extend(res)
        conc_elapsed = time.perf_counter() - t_c0

        arr_seq = np.array(seq_e2e)
        arr_mod = np.array(seq_mod)
        arr_conc = np.array(conc_e2e)

        out = {
            "server": "uvicorn_http_loopback",
            "feature_source": source_desc,
            "requests": n_requests,
            "e2e_p50_ms": round(float(np.percentile(arr_seq, 50)), 3),
            "e2e_p95_ms": round(float(np.percentile(arr_seq, 95)), 3),
            "e2e_p99_ms": round(float(np.percentile(arr_seq, 99)), 3),
            "seq_throughput_rps": round(n_requests / max(seq_elapsed, 1e-6), 1),
            "model_p50_ms": round(float(np.percentile(arr_mod, 50)), 3),
            "model_p95_ms": round(float(np.percentile(arr_mod, 95)), 3),
            "model_p99_ms": round(float(np.percentile(arr_mod, 99)), 3),
            "concurrent_8_e2e_p50_ms": round(float(np.percentile(arr_conc, 50)), 3),
            "concurrent_8_e2e_p95_ms": round(float(np.percentile(arr_conc, 95)), 3),
            "concurrent_8_e2e_p99_ms": round(float(np.percentile(arr_conc, 99)), 3),
            "concurrent_8_throughput_rps": round(n_requests / max(conc_elapsed, 1e-6), 1),
            "drift_on_real_test_traffic": drift_res,
        }
        out_path = study_dir / "results" / "inference_latency.json"
        out_path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
        return out
    finally:
        server.should_exit = True
        thread.join(timeout=5)


if __name__ == "__main__":
    res = benchmark_inference_api(Path(__file__).resolve().parents[1], n_requests=1000)
    print(json.dumps(res, indent=2))
