"""Golden vectors that pin the Go port (gateway/internal/tenure) to this module.

    python -m agentgate.tenure.golden gateway/internal/tenure/testdata/golden.json

Two kinds of vector: log e-values of both processes over a grid of (eps, k, n),
and scripted observation sequences with the tier after every step.
"""
from __future__ import annotations

import json
import random
import sys

from .certify import CategoryState, Tier, promotion_process, revocation_process

EPS = (0.01, 0.02, 0.05, 0.10, 0.20)
NS = (0, 1, 2, 5, 10, 50, 100, 300, 1000)


def process_vectors() -> list[dict]:
    out = []
    for eps in EPS:
        for kind, make in (("promotion", promotion_process), ("revocation", revocation_process)):
            proc = make(eps)
            for n in NS:
                for k in sorted({0, 1, 2, n // 20, n // 10, n // 4, n} - {-1}):
                    if 0 <= k <= n:
                        out.append({"kind": kind, "eps": eps, "k": k, "n": n, "log_e": proc.log_e(k, n)})
    return out


def sequence(eps: float, alpha: float, good: float, drift: float, seed: int) -> dict:
    """Supervised at rate `good` until promoted, audits at `drift` until revoked, then again."""
    rng = random.Random(seed)
    s = CategoryState(category="c", eps=eps, alpha=alpha)
    steps = []
    for phase in range(2):
        while s.tier is Tier.SUPERVISED and s.n < 3000:
            failed = rng.random() < good
            steps.append({"op": "observe", "failed": failed, "tier": s.observe(failed).value})
        if phase == 0:
            while s.tier is Tier.AUTONOMOUS and s.audit_n < 3000:
                failed = rng.random() < drift
                steps.append({"op": "audit", "failed": failed, "tier": s.audit(failed).value})
    return {"eps": eps, "alpha": alpha, "steps": steps,
            "final": {"tier": s.tier.value, "cycle": s.cycle, "n": s.n, "k": s.k,
                      "audit_n": s.audit_n, "audit_k": s.audit_k}}


def build() -> dict:
    return {
        "processes": process_vectors(),
        "sequences": [
            sequence(0.10, 0.05 / 6, 0.01, 0.40, 1),
            sequence(0.05, 0.05 / 6, 0.005, 0.25, 2),
            sequence(0.20, 0.05, 0.05, 0.60, 3),
        ],
    }


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "golden.json"
    with open(path, "w") as f:
        json.dump(build(), f, indent=1)
        f.write("\n")
