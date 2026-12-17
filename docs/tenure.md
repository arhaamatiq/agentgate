# Tenure: autonomy earned from evidence

AgentGate decides what an agent may do at all. Tenure decides when a person can
stop approving each call.

Every state-changing category of call (say `restart_service` or `grant_access`)
starts **supervised**: AgentGate allows it, then it waits for a person. A category
becomes **autonomous** when independently checked evidence shows, with a guarantee
that survives being checked after every observation, that its error rate is below a
target you set. Random audits of autonomous calls take it back if the rate drifts
up. Any change to the agent's model, prompt, tools or policy starts the evidence
over. Operators can **freeze** a category so it never graduates.

A qualification only ever removes an approval step. A call AgentGate blocks is
blocked in every tier.

**Status.** Tenure is a tested module: the Python package, its Go port and the
benchmark below. It is not yet wired into the gateway or the AgentGate Cloud
console; the [integration](#agentgate-cloud-integration-planned-not-built) at the
end of this page is a plan.

```
tool call ─► AgentGate (mandate rules, judge) ─► block ───────────────────► never runs
                                               └► allow ─► Tenure tier ─► supervised: wait for a person
                                                                       └► autonomous: run (a random share audited)
```

| | |
|---|---|
| Python | `agentgate/tenure/` (standard library only) |
| Go | `gateway/internal/tenure/`, an exact port pinned to the Python module by `testdata/golden.json` |
| Tests | `tests/test_tenure.py` (exact checks of the guarantees), `gateway/internal/tenure/tenure_test.go` |
| Benchmark | `bench/tenure/guarantees.py` → `bench/results/tenure_guarantees.json` |

## The guarantee

For one agent version and one category, Tenure certifies

    P(the agent's call is wrong AND AgentGate allows it) < eps

- **Anytime-valid.** Promotion tests "the rate is at least eps" and revocation tests
  "the rate is at most eps", each with an e-process (an equal-weight mixture of
  likelihood ratios over a grid of alternatives). By Ville's inequality each crosses
  its threshold under its null with probability at most its alpha, however often it
  is checked.
- **One budget.** alpha (default 0.05) is shared by all K categories (alpha/K each)
  and by repeated promotion attempts after a revocation (halved per attempt), so the
  chance that any category is ever certified while at or above its target is at
  most alpha.
- **What counts as evidence.** One label per independent observation (a fresh task,
  not a retry of the same one), judging the call exactly as the agent proposed it,
  before anyone corrected it. An approval is not a label: a clean approved run
  measures the reviewer, not the agent. Audits must be chosen before the call is
  seen.
- **What it covers.** The distribution of tasks the evidence came from. A certificate
  earned on one workload says nothing about tasks that workload does not contain.

## Benchmark: the decision rules themselves

Failures i.i.d. Bernoulli; exact computation except the rolling window (20,000 seeded
runs). Probability of certifying within 1,000 observations a category whose true
error rate is at or above the target:

| target | true rate | Tenure, 6 categories | Tenure, 1 category | Clopper-Pearson checked every time | 10 clean in a row | 48 of last 50 |
|---|---|---|---|---|---|---|
| 5% | 5.0% | 0.24% | 1.60% | 23.1% | 100% | 100% |
| 5% | 7.5% | 0.00% | 0.04% | 1.7% | 100% | 100% |
| 10% | 10.0% | 0.28% | 1.81% | 27.2% | 100% | 99.9% |
| 10% | 15.0% | 0.00% | 0.03% | 1.5% | 100% | 72.7% |

What it costs: clean results needed before the first certification with 6 categories
sharing the budget: 71 at a 10% target, 146 at 5%, 371 at 2%. A category truly at
1.25% against a 5% target is certified within 400 observations 82% of the time; one
at 2.5% against 5% only 19% of the time (73% within 1,000).

Revocation, 6 categories: at a true rate equal to the target it fires within 300
audits 0.4% of the time. At twice a 10% target it fires within 300 audits 93.7% of the
time; at twice a 5% target, 58.2%; at four times, 100%.

## Benchmark: agents on a ticket desk

The table above measures the rules on simulated outcomes. The
[ticket desk](../bench/tenure/desk/README.md) measures them on outcomes from
real models: an agent handles tickets for a shared ML platform (grant access,
raise a GPU quota, rotate a key, restart or scale an endpoint, roll back a
deployment, clean up stale resources), every tool call goes through the
AgentGate gateway, two independently written checkers label each call, and the
same promotion rules are replayed on the log. Results are in the
[README](../README.md#tenure) and `bench/results/tenure_ticket_desk.json`;
`make tenure-desk` reproduces them from the committed run.

## Composition in code

```python
from agentgate import PolicyEngine
from agentgate.tenure import Certifier, decide, version_key

cert = Certifier({"restart_service": 0.05, "grant_access": 0.05, "delete_resource": 0.01},
                 frozen=frozenset({"delete_resource"}))
key = version_key("ops-agent", model, prompt_sha, tools_sha, policy_sha)

verdict = engine.evaluate_full(call)                      # AgentGate first
decision = decide(verdict, cert.tier(key, call.tool_name))  # block | hold | execute
```

## AgentGate Cloud integration (planned, not built)

- **Schema.** `qualifications` (agent, version key, category, eps, tier, cycle, n, k,
  audit n, audit k) and an append-only `evidence` table, unique on (agent, version
  key, category, observation id) so a label can never be counted twice.
- **API.** `PUT /api/v1/agents/{id}/categories` declares categories, targets and frozen
  ones. `POST /api/v1/agents/{id}/evidence` takes labels from Breakwater or another
  verifier, applies them in order in one transaction with the Go port, and is
  idempotent on observation id. `GET /api/v1/agents/{id}/qualifications` returns
  tiers, evidence and the distance to each threshold.
- **Version key.** Agents carry model, prompt and tool hashes; the policy hash comes
  from the policy itself. A new key has no evidence, so every category is supervised.
- **Gateway.** The node policy (`GET /api/v1/nodes/{id}/policy`) carries each agent's
  autonomous categories for its current key. After an allow, a call in a supervised
  category is held. Until Cloud has an approvals queue, a hold fails closed. An
  autonomous call is audited when a hash of its call id falls under the audit rate,
  so the choice cannot depend on the call's content.
- **Console.** A qualification panel on the agent page: each category's tier, evidence,
  progress to its threshold and history, and a note that the next model or prompt
  change resets it.
