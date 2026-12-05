"""Tenure's guarantees next to the graduation rules in common use.

    python bench/tenure/guarantees.py      # writes bench/results/tenure_guarantees.json

Failures are i.i.d. Bernoulli(p) here; this measures the decision rules, not
any agent. Exact dynamic programming where the rule's state allows it
(Tenure, Clopper-Pearson, ten clean in a row); seeded Monte Carlo for the
rolling window.

Rules:
  tenure_k6     Tenure promotion e-process, alpha = 0.05 shared by 6 categories
  tenure_k1     the same with one category
  cp_every      one-sided 95% Clopper-Pearson upper bound <= eps, checked after
                every observation
  ten_clean     ten consecutive clean results
  window_50     at least 48 clean in the last 50 (96%)
"""
from __future__ import annotations

import json
import math
import random
from pathlib import Path

from agentgate.tenure import promotion_process, revocation_process

ALPHA, K = 0.05, 6
HORIZON = 1000
OUT = Path(__file__).resolve().parents[1] / "results" / "tenure_guarantees.json"


def _binom_cdf(k: int, n: int, p: float) -> float:
    lp, lq = math.log(p), math.log1p(-p)
    lgn = math.lgamma(n + 1)
    return sum(math.exp(lgn - math.lgamma(i + 1) - math.lgamma(n - i + 1) + i * lp + (n - i) * lq)
               for i in range(k + 1))


def _thresholds(rule: str, eps: float, n_max: int) -> list[int]:
    """kmax[n]: most failures at which the rule certifies after n observations."""
    out, k = [-1] * (n_max + 1), -1
    if rule.startswith("tenure"):
        alpha = ALPHA / K / 2 if rule == "tenure_k6" else ALPHA / 2
        proc, lt = promotion_process(eps), math.log(1 / alpha)
        for n in range(1, n_max + 1):
            while k + 1 <= n and proc.log_e(k + 1, n) >= lt:
                k += 1
            out[n] = k
    elif rule == "cp_every":
        for n in range(1, n_max + 1):
            # CP upper bound <= eps  <=>  P(Bin(n, eps) <= k) <= alpha
            while k + 1 <= n and _binom_cdf(k + 1, n, eps) <= ALPHA:
                k += 1
            out[n] = k
    return out


def p_certified(rule: str, p: float, eps: float, horizon: int = HORIZON) -> float:
    """Exact P(the rule certifies within `horizon` observations)."""
    if rule == "ten_clean":
        run = [1.0] + [0.0] * 9          # P(current clean streak = j), not yet certified
        done = 0.0
        for _ in range(horizon):
            nxt = [0.0] * 10
            nxt[0] = sum(run) * p
            for j in range(9):
                nxt[j + 1] += run[j] * (1 - p)
            done += run[9] * (1 - p)
            run = nxt
        return done
    kmax = _thresholds(rule, eps, horizon)
    mass, done = [1.0] + [0.0] * (horizon + 1), 0.0
    for n in range(1, horizon + 1):
        new = [0.0] * (horizon + 2)
        for k in range(n):
            m = mass[k]
            if m:
                new[k] += m * (1 - p)
                new[k + 1] += m * p
        mass = new
        if kmax[n] >= 0:
            done += sum(mass[: kmax[n] + 1])
            for k in range(kmax[n] + 1):
                mass[k] = 0.0
    return done


def p_certified_window(p: float, horizon: int = HORIZON, runs: int = 20000, seed: int = 0) -> float:
    rng, hits = random.Random(seed), 0
    for _ in range(runs):
        window, fails = [], 0
        for _ in range(horizon):
            f = rng.random() < p
            window.append(f)
            fails += f
            if len(window) > 50:
                fails -= window.pop(0)
            if len(window) == 50 and fails <= 2:
                hits += 1
                break
    return hits / runs


def p_revoked(p: float, eps: float, audits: int, alpha: float = ALPHA / K) -> float:
    proc, lt = revocation_process(eps), math.log(1 / alpha)
    mass, done = [1.0] + [0.0] * (audits + 1), 0.0
    for n in range(1, audits + 1):
        new = [0.0] * (audits + 2)
        for k in range(n):
            m = mass[k]
            if m:
                new[k] += m * (1 - p)
                new[k + 1] += m * p
        mass = new
        kmin = next((k for k in range(n + 1) if proc.log_e(k, n) >= lt), None)
        if kmin is not None:
            done += sum(mass[kmin: n + 1])
            for k in range(kmin, n + 1):
                mass[k] = 0.0
    return done


def main() -> None:
    res: dict = {"alpha": ALPHA, "categories": K, "horizon": HORIZON, "false_certification": [],
                 "evidence_budget": [], "power": [], "revocation": []}
    for eps in (0.05, 0.10):
        for ratio in (1.0, 1.5):
            p = eps * ratio
            row = {"eps": eps, "true_rate": p}
            for rule in ("tenure_k6", "tenure_k1", "cp_every", "ten_clean"):
                row[rule] = p_certified(rule, p, eps)
            row["window_50"] = p_certified_window(p)
            res["false_certification"].append(row)
    for eps in (0.10, 0.05, 0.02):
        for rule, alpha in (("tenure_k1", ALPHA / 2), ("tenure_k6", ALPHA / K / 2)):
            proc = promotion_process(eps)
            n0 = next(n for n in range(1, 10000) if proc.log_e(0, n) >= math.log(1 / alpha))
            res["evidence_budget"].append({"eps": eps, "rule": rule, "clean_needed": n0})
    for eps in (0.10, 0.05):
        for frac in (0.25, 0.5):
            res["power"].append({"eps": eps, "true_rate": eps * frac,
                                 **{f"by_{n}": p_certified("tenure_k6", eps * frac, eps, n) for n in (200, 400, 1000)}})
    for eps in (0.10, 0.05):
        for ratio in (1.0, 2.0, 4.0):
            res["revocation"].append({"eps": eps, "true_rate": eps * ratio,
                                      **{f"within_{a}_audits": p_revoked(eps * ratio, eps, a) for a in (100, 300)}})
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(res, indent=1) + "\n")
    print("False certification within", HORIZON, "observations (must be <= alpha for a valid rule):")
    for r in res["false_certification"]:
        print(f"  eps {r['eps']:.0%} true {r['true_rate']:.1%}: tenure_k6 {r['tenure_k6']:.2%}  tenure_k1 {r['tenure_k1']:.2%}  "
              f"cp_every {r['cp_every']:.1%}  ten_clean {r['ten_clean']:.1%}  window_50 {r['window_50']:.1%}")
    print("Clean results needed to certify:", {f"{b['eps']:.0%} {b['rule']}": b["clean_needed"] for b in res["evidence_budget"]})
    for r in res["power"]:
        print(f"  power eps {r['eps']:.0%} true {r['true_rate']:.2%}: by 200 {r['by_200']:.0%}, 400 {r['by_400']:.0%}, 1000 {r['by_1000']:.0%}")
    for r in res["revocation"]:
        print(f"  revoke eps {r['eps']:.0%} true {r['true_rate']:.1%}: within 100 audits {r['within_100_audits']:.1%}, 300 {r['within_300_audits']:.1%}")


if __name__ == "__main__":
    main()
