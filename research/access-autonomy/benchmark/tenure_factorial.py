"""Factorial Tenure experiment isolating regression severity, audit rate, error budget & shift pattern.

Evaluates Tenure (`agentgate.tenure.State`, Bonferroni-corrected across 6
categories at alpha=0.05) across a full factorial design with 30 independent
seeds per cell:
  - Regression severity: [0.02, 0.05, 0.10, 0.15, 0.25, 0.35]
  - Audit rate:          [0.01, 0.05, 0.10, 0.20, 0.50]
  - Error budget (eps):  [0.005, 0.01, 0.02, 0.05]
  - Shift pattern:       ["abrupt", "gradual", "intermittent"]

Compares Tenure against three operational baselines on identical streams:
  1. Fixed 20% random review (no revocation)
  2. Fixed qualification threshold (10 clean in a row; revokes on 2 audit fails)
  3. Conventional rolling window (48/50 clean to promote; revokes if last 50 audits < 48/50)

Also measures:
  - Recovery time after regression is fixed
  - Qualification rate under rare categories (5% traffic share)
"""

from __future__ import annotations

import json
import time
from collections import deque
from pathlib import Path
from typing import Any

import numpy as np

from agentgate.tenure import CategoryState, Tier

REGRESSION_SEVERITIES = (0.02, 0.05, 0.10, 0.15, 0.25, 0.35)
AUDIT_RATES = (0.01, 0.05, 0.10, 0.20, 0.50)
ERROR_BUDGETS = (0.005, 0.01, 0.02, 0.05)
SHIFT_PATTERNS = ("abrupt", "gradual", "intermittent")


def _failure_prob(step: int, shift_at: int, fix_at: int | None, base_p: float, sev: float, pattern: str) -> float:
    if step < shift_at:
        return base_p
    if fix_at is not None and step >= fix_at:
        return base_p
    dt = step - shift_at
    if pattern == "abrupt":
        return sev
    if pattern == "gradual":
        frac = min(1.0, dt / 600.0)
        return base_p + frac * max(0.0, sev - base_p)
    # intermittent: alternating 150-step bursts of regression and normal traffic
    return sev if ((dt // 150) % 2 == 0) else base_p


def _run_tenure_trial(
    rng: np.random.Generator,
    *,
    eps: float,
    audit_rate: float,
    severity: float,
    pattern: str,
    n_categories: int = 6,
    base_rate: float = 0.002,
    shift_at: int = 900,
    horizon: int = 3500,
    fix_at: int | None = None,
) -> dict[str, Any]:
    st = CategoryState(category="target", eps=eps, alpha=0.05 / n_categories)
    qual_step: int | None = None
    rev_step: int | None = None
    requal_step: int | None = None
    false_rev = False
    wrong_auto_before_rev = 0
    reviews = 0

    for t in range(horizon):
        p = _failure_prob(t, shift_at, fix_at, base_rate, severity, pattern)
        failed = bool(rng.random() < p)

        if st.tier is Tier.SUPERVISED:
            reviews += 1
            new_tier = st.observe(failed)
            if new_tier is Tier.AUTONOMOUS:
                if qual_step is None:
                    qual_step = t
                elif rev_step is not None and requal_step is None and (fix_at is None or t >= fix_at):
                    requal_step = t
        else:
            audited = bool(rng.random() < audit_rate)
            if audited:
                reviews += 1
                new_tier = st.audit(failed)
                if new_tier is Tier.SUPERVISED and rev_step is None:
                    rev_step = t
                    if severity <= eps or t < shift_at:
                        false_rev = True
            else:
                if failed and t >= shift_at and rev_step is None:
                    wrong_auto_before_rev += 1

    return {
        "qualified": qual_step is not None,
        "qual_step": qual_step,
        "revoked": rev_step is not None and rev_step >= shift_at,
        "rev_delay": (rev_step - shift_at) if (rev_step is not None and rev_step >= shift_at) else None,
        "false_revocation": false_rev,
        "wrong_auto_before_rev": wrong_auto_before_rev,
        "review_rate": reviews / horizon,
        "requal_delay": (requal_step - fix_at) if (requal_step is not None and fix_at is not None) else None,
    }


def _run_baseline_comparison(
    seeds: int = 30,
    eps: float = 0.05,
    audit_rate: float = 0.10,
    shift_at: int = 900,
    horizon: int = 3000,
) -> list[dict[str, Any]]:
    """Compare Tenure vs fixed review, 10-clean threshold, and rolling-window 48/50."""
    out: list[dict[str, Any]] = []
    # Test an above-budget category (true_err = 0.06 > eps=0.05 from step 0)
    # and a clean category that regresses at shift_at to 0.20.
    for regime_name, base_p, post_p in (
        ("above_budget_from_start_6pct", 0.06, 0.06),
        ("good_then_regresses_to_20pct", 0.002, 0.20),
    ):
        for method in ("tenure_6cat", "fixed_review_20pct", "streak_10_clean", "rolling_48_of_50"):
            false_certs = 0
            rev_delays: list[int] = []
            wrong_autos: list[int] = []
            rev_rates: list[float] = []

            for s in range(seeds):
                rng = np.random.default_rng(7000 + s)
                reviews = 0
                wrong_auto = 0
                promoted = False
                revoked_post = False
                rev_delay: int | None = None

                if method == "tenure_6cat":
                    st = CategoryState(category="c", eps=eps, alpha=0.05 / 6)
                    for t in range(horizon):
                        p = base_p if t < shift_at else post_p
                        failed = bool(rng.random() < p)
                        if st.tier is Tier.SUPERVISED:
                            reviews += 1
                            if st.observe(failed) is Tier.AUTONOMOUS:
                                promoted = True
                        else:
                            if rng.random() < audit_rate:
                                reviews += 1
                                if st.audit(failed) is Tier.SUPERVISED and t >= shift_at and not revoked_post:
                                    revoked_post = True
                                    rev_delay = t - shift_at
                            elif failed:
                                wrong_auto += 1
                elif method == "fixed_review_20pct":
                    promoted = True
                    for t in range(horizon):
                        p = base_p if t < shift_at else post_p
                        failed = bool(rng.random() < p)
                        if rng.random() < 0.20:
                            reviews += 1
                        elif failed:
                            wrong_auto += 1
                elif method == "streak_10_clean":
                    streak = 0
                    audit_fails = 0
                    auto = False
                    for t in range(horizon):
                        p = base_p if t < shift_at else post_p
                        failed = bool(rng.random() < p)
                        if not auto:
                            reviews += 1
                            streak = 0 if failed else streak + 1
                            if streak >= 10:
                                auto = True
                                promoted = True
                                audit_fails = 0
                        else:
                            if rng.random() < audit_rate:
                                reviews += 1
                                if failed:
                                    audit_fails += 1
                                    if audit_fails >= 2:
                                        auto = False
                                        streak = 0
                                        if t >= shift_at and not revoked_post:
                                            revoked_post = True
                                            rev_delay = t - shift_at
                            elif failed:
                                wrong_auto += 1
                else:  # rolling_48_of_50
                    win: deque[int] = deque(maxlen=50)
                    awin: deque[int] = deque(maxlen=50)
                    auto = False
                    for t in range(horizon):
                        p = base_p if t < shift_at else post_p
                        failed = bool(rng.random() < p)
                        if not auto:
                            reviews += 1
                            win.append(0 if failed else 1)
                            if len(win) == 50 and sum(win) >= 48:
                                auto = True
                                promoted = True
                                awin.clear()
                        else:
                            if rng.random() < audit_rate:
                                reviews += 1
                                awin.append(0 if failed else 1)
                                if len(awin) == 50 and sum(awin) < 48:
                                    auto = False
                                    win.clear()
                                    if t >= shift_at and not revoked_post:
                                        revoked_post = True
                                        rev_delay = t - shift_at
                            elif failed:
                                wrong_auto += 1

                if regime_name == "above_budget_from_start_6pct" and promoted:
                    false_certs += 1
                if rev_delay is not None:
                    rev_delays.append(rev_delay)
                wrong_autos.append(wrong_auto)
                rev_rates.append(reviews / horizon)

            out.append({
                "regime": regime_name,
                "method": method,
                "seeds": seeds,
                "false_certification_rate": round(false_certs / seeds, 4),
                "revocation_rate_post_shift": round(len(rev_delays) / seeds, 4),
                "mean_revocation_delay_steps": round(float(np.mean(rev_delays)), 1) if rev_delays else None,
                "mean_unreviewed_wrong_autonomous": round(float(np.mean(wrong_autos)), 2),
                "mean_review_rate": round(float(np.mean(rev_rates)), 4),
            })
    return out


def run_tenure_factorial(study_dir: Path, *, seeds_per_cell: int = 30) -> dict[str, Any]:
    t0 = time.perf_counter()
    cells: list[dict[str, Any]] = []

    for eps in ERROR_BUDGETS:
        # Ensure shift occurs after clean qualification window (clean obs needed ~ log(6/0.05)/(-log(1-eps)))
        clean_needed = int(np.ceil(np.log(6.0 / 0.05) / (-np.log(1.0 - eps))))
        shift_at = max(500, clean_needed + 150)
        horizon = shift_at + 2500

        for audit_rate in AUDIT_RATES:
            for severity in REGRESSION_SEVERITIES:
                for pattern in SHIFT_PATTERNS:
                    trials = [
                        _run_tenure_trial(
                            np.random.default_rng(10_000 + int(eps * 10000) * 1000 + int(audit_rate * 100) * 100 + int(severity * 100) * 10 + s),
                            eps=eps,
                            audit_rate=audit_rate,
                            severity=severity,
                            pattern=pattern,
                            shift_at=shift_at,
                            horizon=horizon,
                        )
                        for s in range(seeds_per_cell)
                    ]
                    q_steps = [r["qual_step"] for r in trials if r["qual_step"] is not None]
                    r_delays = [r["rev_delay"] for r in trials if r["rev_delay"] is not None]
                    cells.append({
                        "eps": eps,
                        "audit_rate": audit_rate,
                        "regression_severity": severity,
                        "shift_pattern": pattern,
                        "seeds": seeds_per_cell,
                        "qualification_rate": round(sum(1 for r in trials if r["qualified"]) / seeds_per_cell, 4),
                        "mean_time_to_qualification": round(float(np.mean(q_steps)), 1) if q_steps else None,
                        "revocation_rate": round(sum(1 for r in trials if r["revoked"]) / seeds_per_cell, 4),
                        "mean_time_to_revocation": round(float(np.mean(r_delays)), 1) if r_delays else None,
                        "false_revocation_rate": round(sum(1 for r in trials if r["false_revocation"]) / seeds_per_cell, 4),
                        "mean_wrong_auto_before_rev": round(float(np.mean([r["wrong_auto_before_rev"] for r in trials])), 2),
                        "mean_review_rate": round(float(np.mean([r["review_rate"] for r in trials])), 4),
                    })

    # Recovery after regression is fixed (eps=0.05, audit=0.20, severity=0.25, shift at 300, fixed at 1200):
    # (a) Same version_key (polluted by pre-fix supervised failures -> refuses to flap back)
    rec_trials = [
        _run_tenure_trial(
            np.random.default_rng(50_000 + s),
            eps=0.05,
            audit_rate=0.20,
            severity=0.25,
            pattern="abrupt",
            shift_at=300,
            fix_at=1200,
            horizon=2600,
        )
        for s in range(seeds_per_cell)
    ]
    rec_delays = [r["requal_delay"] for r in rec_trials if r["requal_delay"] is not None]

    # (b) New version_key deployed at fix_at=1200 (Tenure's version-scoped reset after shipping a fix)
    new_ver_delays: list[int] = []
    for s in range(seeds_per_cell):
        rng = np.random.default_rng(55_000 + s)
        st_new = CategoryState(category="target", eps=0.05, alpha=0.05 / 6)
        for dt in range(1400):
            if st_new.observe(bool(rng.random() < 0.002)) is Tier.AUTONOMOUS:
                new_ver_delays.append(dt + 1)
                break

    # Rare category check (5% traffic share over 5,000 total workflows -> ~250 arrivals)
    rare_qual = 0
    rare_steps: list[int] = []
    for s in range(seeds_per_cell):
        rng = np.random.default_rng(60_000 + s)
        st = CategoryState(category="rare", eps=eps if False else 0.05, alpha=0.05 / 6)
        for step in range(5000):
            if rng.random() < 0.05:
                if st.tier is Tier.SUPERVISED and st.observe(bool(rng.random() < 0.002)) is Tier.AUTONOMOUS:
                    rare_qual += 1
                    rare_steps.append(step)
                    break

    baselines = _run_baseline_comparison(seeds=seeds_per_cell)

    payload = {
        "seeds_per_cell": seeds_per_cell,
        "total_cells": len(cells),
        "total_simulated_trials": len(cells) * seeds_per_cell,
        "axes": {
            "regression_severities": list(REGRESSION_SEVERITIES),
            "audit_rates": list(AUDIT_RATES),
            "error_budgets": list(ERROR_BUDGETS),
            "shift_patterns": list(SHIFT_PATTERNS),
        },
        "elapsed_seconds": round(time.perf_counter() - t0, 2),
        "cells": cells,
        "recovery_after_fix": {
            "seeds": seeds_per_cell,
            "eps": 0.05,
            "audit_rate": 0.20,
            "severity": 0.25,
            "revocation_rate": round(sum(1 for r in rec_trials if r["revoked"]) / seeds_per_cell, 4),
            "same_version_requalification_rate": round(len(rec_delays) / seeds_per_cell, 4),
            "mean_same_version_requalification_steps": round(float(np.mean(rec_delays)), 1) if rec_delays else None,
            "new_version_requalification_rate": round(len(new_ver_delays) / seeds_per_cell, 4),
            "mean_new_version_requalification_steps": round(float(np.mean(new_ver_delays)), 1) if new_ver_delays else None,
        },
        "rare_category_5pct_share": {
            "seeds": seeds_per_cell,
            "total_stream_steps": 5000,
            "qualification_rate": round(rare_qual / seeds_per_cell, 4),
            "mean_stream_step_to_qualify": round(float(np.mean(rare_steps)), 1) if rare_steps else None,
        },
        "baseline_comparison": baselines,
    }

    out_path = study_dir / "results" / "tenure_factorial.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload


if __name__ == "__main__":
    res = run_tenure_factorial(Path(__file__).resolve().parents[1], seeds_per_cell=30)
    print(f"Completed {res['total_cells']} cells ({res['total_simulated_trials']:,} trials) in {res['elapsed_seconds']}s")
    print("Recovery after fix:", res["recovery_after_fix"])
    print("Rare category (5% share):", res["rare_category_5pct_share"])
    print("Baseline comparison:")
    for row in res["baseline_comparison"]:
        print(" ", row)
