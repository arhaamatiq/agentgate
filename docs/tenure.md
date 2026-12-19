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

**Status.** Tenure is wired end to end across the Python library
(`agentgate/tenure/`, `agentgate/outcomes/`), the Go gateway
(`gateway/internal/tenure/`, `gateway/internal/gateway/`), the AgentGate Cloud
management API (`gateway/internal/cloud/`) and the Cloud console (`cloud/`).
Agents without a `tenure` block in their policy behave identically to earlier
releases.

```
tool call ─► AgentGate (mandate rules, judge) ─► block ───────────────────► never runs
                                               └► allow ─► Tenure tier ─► supervised / frozen / high risk: hold (needs bound single-use approval)
                                                                       └► autonomous: execute (random share audited by call-id hash)
```

| | |
|---|---|
| Python | `agentgate/tenure/` (standard library only), composed with `agentgate/outcomes/` |
| Go | `gateway/internal/tenure/` (exact port pinned by `testdata/golden.json`), enforced in `gateway/internal/gateway/` |
| Cloud | Qualification tables, idempotent evidence ingestion, approval queue and Outcomes view (`gateway/internal/cloud/`, `cloud/src/`) |
| Tests | `tests/test_tenure.py`, `tests/test_outcomes.py`, `gateway/internal/tenure/tenure_test.go`, `gateway/internal/gateway/tenure_test.go`, `gateway/internal/cloud/tenure_test.go`, `cloud/e2e/05-tenure-outcomes.spec.ts` |
| Benchmarks | `bench/tenure/guarantees.py` → `bench/results/tenure_guarantees.json`; end-to-end study in [`research/access-autonomy/`](../research/access-autonomy/) |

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

## AgentGate Cloud and gateway integration

- **Schema.** `agent_categories`, `qualifications` (agent, version key,
  category, eps, alpha, tier, cycle, n, k, audit n, audit k, transition
  history), append-only `evidence` (unique on workspace, agent, version key,
  category, observation id), `approvals` and `task_runs` in
  `gateway/internal/cloud/schema.sql` (implemented on both `MemoryStore` and
  `PostgresStore`).
- **API.**
  - `PUT /api/v1/agents/{id}/categories` declares categories, error targets
    (`eps`), audit rates, mapped tools, frozen categories and optional
    `risk_hold_threshold`.
  - `POST /api/v1/agents/{id}/evidence` ingests single or batched verifier
    labels, rejects `human_corrected: true` labels, enforces version-key
    matching, applies them transactionally with the Go Tenure port, and skips
    duplicate `observation_id`s idempotently.
  - `GET /api/v1/agents/{id}/qualifications` returns the active version key,
    per-category standing, e-values, thresholds, transition history and recent
    evidence.
  - `GET /api/v1/approvals`, `POST /api/v1/approvals`,
    `POST /api/v1/approvals/{id}/resolve`, and
    `POST /api/v1/approvals/{id}/redeliver` manage the review queue for held
    calls, forward approved single-use tokens to the agent's gateway node, and
    track durable delivery status (`pending` / `delivered` / `failed` with
    attempt counts and explicit redelivery recovery).
  - `GET /api/v1/runs`, `POST /api/v1/runs`, `GET /api/v1/runs/{id}` record and
    inspect delegated task outcomes, authority, state diffs and independent
    verification evidence.
- **Version key.** Agents carry `model`, `prompt_sha` and `tools_sha`; the
  policy digest is hashed from the assigned policy's effective fields. Any edit
  to the model, prompt, tools or policy produces a new version key with zero
  evidence, resetting every non-frozen category to `supervised`.
- **Gateway.** `GET /api/v1/nodes/{id}/policy` emits each governed agent's
  `tenure:` block (`version_key`, `audit_rate`, `risk_hold_threshold`,
  `tool_categories`, `autonomous`, `supervised`, `frozen`). After an AgentGate
  allow, supervised, frozen, or risk-escalated calls return `verdict: "hold"`
  (which fails closed on MCP and the Python SDK) unless a valid single-use
  approval bound to `(agent_id, tool_name, args_sha256)` is presented.
  Approval records live in the gateway's shared `state.Store` (atomic Redis Lua
  scripts across replicas, or durable atomic file persistence via
  `AGENTGATE_APPROVALS_FILE` on single-node deployments): repeated delivery of
  an identical grant is idempotent (`200 OK`), conflicting bindings return
  `409 Conflict`, and consumed approvals are never resurrected.
  Autonomous calls are sampled for audit from `SHA-256(decision_id)` alone.
- **Console.** The Agent Detail page displays the active version key, category
  standings, evidence counts, threshold progress meters and Freeze/Unfreeze
  controls. The Outcomes page (`/outcomes`) displays operational totals,
  delegated workflow runs with inspectable authority/diff/verification drawers,
  and the interactive Approval Queue.
