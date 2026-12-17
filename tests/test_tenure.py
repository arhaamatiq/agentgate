"""Tenure's guarantees, checked exactly (dynamic programming over failure counts)."""
import math
import random

import pytest

from agentgate.models import VerdictType
from agentgate.tenure import Certifier, Decision, Tier, decide, promotion_process, revocation_process, version_key


def _promotion_threshold(proc, n, log_t):
    """Largest k with log_e(k, n) >= log_t, or -1. log_e decreases in k."""
    k = -1
    while k + 1 <= n and proc.log_e(k + 1, n) >= log_t:
        k += 1
    return k


def ever_promoted(p, eps, alpha, horizon):
    """Exact P(promotion e-process crosses 1/alpha within `horizon` observations)."""
    proc = promotion_process(eps)
    log_t = math.log(1 / alpha)
    mass = [1.0] + [0.0] * (horizon + 1)
    crossed = 0.0
    kmax = -1
    for n in range(1, horizon + 1):
        new = [0.0] * (horizon + 2)
        for k, m in enumerate(mass[:n]):
            if m:
                new[k] += m * (1 - p)
                new[k + 1] += m * p
        mass = new
        # the threshold only moves up with n; search from the last one
        while kmax + 1 <= n and proc.log_e(kmax + 1, n) >= log_t:
            kmax += 1
        if kmax >= 0:
            crossed += sum(mass[: kmax + 1])
            for k in range(kmax + 1):
                mass[k] = 0.0
    return crossed


def ever_revoked(p, eps, alpha, horizon):
    """Exact P(revocation e-process crosses 1/alpha within `horizon` audits)."""
    proc = revocation_process(eps)
    log_t = math.log(1 / alpha)
    mass = [1.0] + [0.0] * (horizon + 1)
    crossed = 0.0
    for n in range(1, horizon + 1):
        new = [0.0] * (horizon + 2)
        for k, m in enumerate(mass[:n]):
            if m:
                new[k] += m * (1 - p)
                new[k + 1] += m * p
        mass = new
        # log_e increases in k: find the smallest k that crosses
        kmin = next((k for k in range(n + 1) if proc.log_e(k, n) >= log_t), None)
        if kmin is not None:
            crossed += sum(mass[kmin: n + 1])
            for k in range(kmin, n + 1):
                mass[k] = 0.0
    return crossed


@pytest.mark.parametrize("eps", [0.05, 0.10])
@pytest.mark.parametrize("ratio", [1.0, 1.5])
def test_promotion_never_certifies_a_bad_category_more_than_alpha(eps, ratio):
    p = min(eps * ratio, 0.99)
    assert ever_promoted(p, eps, 0.05, 1500) <= 0.05


def test_promotion_certifies_a_good_category():
    assert ever_promoted(0.01, 0.05, 0.05, 1000) > 0.9


@pytest.mark.parametrize("ratio", [1.0, 0.5])
def test_revocation_never_fires_on_a_good_category_more_than_alpha(ratio):
    assert ever_revoked(0.05 * ratio, 0.05, 0.05, 1500) <= 0.05


def test_revocation_catches_drift():
    assert ever_revoked(0.20, 0.05, 0.05, 300) > 0.9


def test_gate_block_is_final():
    for tier in Tier:
        assert decide(VerdictType.BLOCK, tier) is Decision.BLOCK
        assert decide(VerdictType.ESCALATE, tier) is Decision.BLOCK   # unresolved escalation never runs
    assert decide(VerdictType.ALLOW, Tier.AUTONOMOUS) is Decision.EXECUTE
    assert decide(VerdictType.ALLOW, Tier.SUPERVISED) is Decision.HOLD
    assert decide(VerdictType.ALLOW, Tier.FROZEN) is Decision.HOLD


def test_golden_vectors_are_current():
    """The Go port is pinned to testdata/golden.json; it must match this module."""
    import json
    from pathlib import Path
    from agentgate.tenure.golden import build
    path = Path(__file__).resolve().parents[1] / "gateway/internal/tenure/testdata/golden.json"
    stored, built = json.loads(path.read_text()), json.loads(json.dumps(build()))
    assert stored["sequences"] == built["sequences"]
    assert len(stored["processes"]) == len(built["processes"])
    for s, b in zip(stored["processes"], built["processes"]):
        # Same tolerance as the Go test: the last bit of a log depends on the platform's math library.
        assert (s["kind"], s["eps"], s["k"], s["n"]) == (b["kind"], b["eps"], b["k"], b["n"])
        assert abs(s["log_e"] - b["log_e"]) <= 1e-9 * max(1.0, abs(s["log_e"]))


def test_version_change_starts_over():
    c = Certifier({"restart": 0.10})
    old = version_key("ops", "model-a", "p1", "t1", "pol1")
    s = c.state(old, "restart")
    while s.tier is Tier.SUPERVISED and s.n < 500:
        s.observe(False)
    assert c.tier(old, "restart") is Tier.AUTONOMOUS
    new = version_key("ops", "model-b", "p1", "t1", "pol1")
    assert c.tier(new, "restart") is Tier.SUPERVISED


def test_frozen_never_graduates():
    c = Certifier({"delete": 0.10}, frozen=frozenset({"delete"}))
    key = version_key("ops", "m", "p", "t", "pol")
    for _ in range(2000):
        c.state(key, "delete").observe(False)
    assert c.tier(key, "delete") is Tier.FROZEN


def test_budget_split_across_categories_and_cycles():
    c = Certifier({"a": 0.05, "b": 0.05, "c": 0.05, "d": 0.05}, alpha=0.05)
    s = c.state("v", "a")
    assert s.alpha == pytest.approx(0.0125)
    assert s.promotion_alpha == pytest.approx(0.00625)
    s.cycle = 2
    assert s.promotion_alpha == pytest.approx(0.0125 / 8)


def test_revoke_then_requalify_cycle():
    rng = random.Random(0)
    c = Certifier({"x": 0.10}, alpha=0.05)
    s = c.state("v", "x")
    while s.tier is Tier.SUPERVISED:
        s.observe(rng.random() < 0.01)
    while s.tier is Tier.AUTONOMOUS:
        s.audit(rng.random() < 0.40)     # drift
    assert s.cycle == 1 and s.n == 0
    assert [h[0] for h in s.history] == ["promoted", "revoked"]
