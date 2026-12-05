"""Anytime-valid qualification of agent action categories.

An action category (one kind of state-changing tool call) starts SUPERVISED:
every proposal waits for a human. Tenure grants AUTONOMOUS when the evidence
rejects "this category's error rate is at least eps", and takes it back when
random post-graduation audits reject "the error rate is at most eps".

Both tests are e-processes: nonnegative supermartingales under their null, so
by Ville's inequality the chance they ever cross 1/alpha is at most alpha, no
matter how often they are checked. A fixed-sample bound (Clopper-Pearson)
checked after every observation does not have that property: at a true rate
equal to the target its false-certification rate climbs well past alpha.

Each e-process is an equal-weight mixture, over a grid of alternatives q, of
the likelihood ratio  (q/eps)^k ((1-q)/(1-eps))^(n-k).

  promotion  (H0: p >= eps): q on a grid inside (0, eps). For q < eps the
             ratio's expected one-step factor is decreasing in p and equals 1
             at p = eps, so it is a supermartingale for every p >= eps.
  revocation (H0: p <= eps): q on a grid above eps. The same argument with
             the signs reversed.

A finite mixture of supermartingales with fixed weights is a supermartingale,
so the grid needs no approximation argument. No dependencies beyond math.

Error budget. With K categories and repeated promotion cycles (a category
that is revoked can qualify again), the chance that any category is ever
certified while its rate is at or above eps is at most alpha: category gets
alpha/K, and its c-th promotion attempt (c = 0, 1, ...) gets
(alpha/K) * 2^-(c+1).

What a certificate means: the proposals that produced it were independent
draws from the same distribution of situations the category will see. It says
nothing about situations that distribution does not contain.
"""
from __future__ import annotations

import enum
import math
from dataclasses import dataclass, field

GRID = 64


def _logsumexp(xs: list[float]) -> float:
    m = max(xs)
    if m == -math.inf:
        return m
    return m + math.log(sum(math.exp(x - m) for x in xs))


@dataclass(frozen=True)
class MixtureEProcess:
    """log e-value of an equal-weight likelihood-ratio mixture over `grid`."""

    eps: float
    grid: tuple[float, ...]

    def log_e(self, k: int, n: int) -> float:
        if n == 0:
            return 0.0
        le = math.log(self.eps)
        l1e = math.log1p(-self.eps)
        terms = [k * (math.log(q) - le) + (n - k) * (math.log1p(-q) - l1e) for q in self.grid]
        return _logsumexp(terms) - math.log(len(self.grid))


def promotion_process(eps: float, grid: int = GRID) -> MixtureEProcess:
    """Tests H0: p >= eps. Alternatives spread evenly over (0, eps)."""
    if not 0 < eps < 1:
        raise ValueError("eps must be in (0, 1)")
    return MixtureEProcess(eps, tuple(eps * (j + 0.5) / grid for j in range(grid)))


def revocation_process(eps: float, max_ratio: float = 6.0, grid: int = GRID) -> MixtureEProcess:
    """Tests H0: p <= eps. Alternatives spread evenly over (eps, min(max_ratio*eps, 0.99)]."""
    if not 0 < eps < 1:
        raise ValueError("eps must be in (0, 1)")
    hi = min(max_ratio * eps, 0.99)
    if hi <= eps:
        raise ValueError("eps too large for a revocation grid")
    return MixtureEProcess(eps, tuple(eps + (hi - eps) * (j + 1) / grid for j in range(grid)))


class Tier(str, enum.Enum):
    SUPERVISED = "supervised"   # every proposal waits for approval
    AUTONOMOUS = "autonomous"   # runs without approval; a random share is audited
    FROZEN = "frozen"           # never graduates (declared by the operator)


@dataclass
class CategoryState:
    """Evidence and tier for one category under one version key."""

    category: str
    eps: float
    alpha: float                       # this category's share of the budget
    frozen: bool = False
    tier: Tier = Tier.SUPERVISED
    cycle: int = 0                     # promotion attempts started so far - 1
    n: int = 0                         # promotion evidence (current cycle)
    k: int = 0
    audit_n: int = 0                   # revocation evidence (current autonomous spell)
    audit_k: int = 0
    history: list[tuple[str, int, int]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.frozen:
            self.tier = Tier.FROZEN
        self._promo = promotion_process(self.eps)
        self._revoke = revocation_process(self.eps)

    @property
    def promotion_alpha(self) -> float:
        return self.alpha * 2.0 ** -(self.cycle + 1)

    def promotion_log_e(self) -> float:
        return self._promo.log_e(self.k, self.n)

    def revocation_log_e(self) -> float:
        return self._revoke.log_e(self.audit_k, self.audit_n)

    def observe(self, failed: bool) -> Tier:
        """A labeled proposal collected while SUPERVISED (shadow evidence).

        The label must come from an independent check of the proposal as the
        agent made it, before any human correction. An approval is not a label.
        """
        if self.tier is Tier.AUTONOMOUS:
            raise RuntimeError("supervised evidence only; use audit() when autonomous")
        self.n += 1
        self.k += int(failed)
        if self.tier is Tier.FROZEN:
            return self.tier             # counted for reporting, never promoted
        if self.promotion_log_e() >= math.log(1.0 / self.promotion_alpha):
            self.tier = Tier.AUTONOMOUS
            self.audit_n = self.audit_k = 0
            self.history.append(("promoted", self.n, self.k))
        return self.tier

    def audit(self, failed: bool) -> Tier:
        """A labeled proposal from the random audit sample while AUTONOMOUS.

        Which actions get audited must be decided before the action is seen
        (a coin flip per action), or the audit stream is biased.
        """
        if self.tier is not Tier.AUTONOMOUS:
            raise RuntimeError("audits apply to autonomous categories only")
        self.audit_n += 1
        self.audit_k += int(failed)
        if self.revocation_log_e() >= math.log(1.0 / self.alpha):
            self.tier = Tier.SUPERVISED
            self.cycle += 1
            self.n = self.k = 0          # a new promotion attempt starts from fresh evidence
            self.history.append(("revoked", self.audit_n, self.audit_k))
        return self.tier


def version_key(agent_id: str, model: str, prompt_sha: str, tools_sha: str, policy_sha: str) -> str:
    """Evidence belongs to exactly this configuration. Any change starts over."""
    return "|".join((agent_id, model, prompt_sha, tools_sha, policy_sha))


@dataclass
class Certifier:
    """Per-version, per-category qualification with one family-wise budget."""

    categories: dict[str, float]               # category -> eps (its error target)
    alpha: float = 0.05
    frozen: frozenset[str] = frozenset()
    _states: dict[str, dict[str, CategoryState]] = field(default_factory=dict)

    def state(self, key: str, category: str) -> CategoryState:
        if category not in self.categories:
            raise KeyError(f"unknown category {category!r}")
        per_version = self._states.setdefault(key, {})
        if category not in per_version:
            per_version[category] = CategoryState(
                category=category,
                eps=self.categories[category],
                alpha=self.alpha / len(self.categories),
                frozen=category in self.frozen,
            )
        return per_version[category]

    def tier(self, key: str, category: str) -> Tier:
        return self.state(key, category).tier
