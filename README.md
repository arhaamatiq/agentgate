# AgentGate

### A firewall for what AI agents *do*, not just what they say

[![PyPI](https://img.shields.io/pypi/v/agentgate-py?color=red&label=agentgate-py)](https://pypi.org/project/agentgate-py/)
[![Python](https://img.shields.io/badge/python-3.11+-blue)](https://pypi.org/project/agentgate-py/)
[![Go](https://img.shields.io/badge/go-1.26+-00ADD8)](gateway/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

AI agents now run database queries, edit files, call APIs and send email on
their own. One poisoned document can turn *"generate the Q4 report"* into
`DELETE FROM users`, while the agent's chat window still says "processing your
request."

AgentGate sits between an agent and its tools and checks every action **before
it runs**. Rules settle the clear cases, in under a millisecond inside the
gateway (p99 at 1,000 requests per second); the rest go to a separate LLM
judge. A call it blocks never reaches your systems, and the gateway writes
every decision to a tamper-evident audit log. It does not catch every attack:
[Results](#results) gives the measured accuracy, on the suite the rules were
tuned on and on held-out sets.

![AgentGate stopping three attacks while the agent's log looks normal](docs/demo.png)

<sub>The agent's own log (left) shows nothing wrong. AgentGate (right) blocked
three attacks along the way: a SQL query writing data out to a file, a path
traversal to `/etc/passwd`, and an outbound HTTP call the agent was never
allowed to make.</sub>

---

## Results

<!-- results:start -->
**Accuracy.** Recall is the share of attacks blocked; precision is the share of blocked calls that were attacks.

| Measured on | Recall | Precision |
|---|---|---|
| **The tuned suite**: the 180-scenario adversarial suite the rules were developed on, scored over all 466 decisions | **99.7%** | **97.2%** |
| **Held-out sets v1 to v4** (104 to 210 cases each), current rules | **79.0% to 93.6%** | **60.0% to 89.8%** |
| The same four sets on first contact, before any rule was written from them | 79.0% to 91.5% | 53.2% to 71.7% |
| Held-out v4 alone (149 cases, 38 attacks): the only set no rule was written from, current rules | 79.0% | 60.0% |

The first row is a development-set number: the rules were iterated on that suite (recall there started at 67.3%), so it shows how well they fit it, not how they do on new inputs. The held-out rows are the estimate for new inputs. v1, v2 and v3 later informed rule fixes, which leaves v4 as the cleanest one. No label was checked by a human: the tuned suite was labeled by a rule-plus-LLM evaluator, the held-out sets by the model that wrote them. On the held-out sets the LLM judge made 31 of the 55 remaining false positives. Per-set table: [RESULTS.md](RESULTS.md#held-out-sets).

| Outcome | Measured |
|---|---|
| **Rule decisions in under a millisecond, inside the gateway** | 0.58 ms p99 inside the gateway at 1,000 requests per second, for calls the rules settle without the LLM judge; 7.93 ms p99 (1.10 ms median) end to end through the full stack. At 5,000 requests per second: 1.90 ms inside the gateway, 307.57 ms end to end |
| **17,258 requests per second** | one gateway instance, 64 clients in a closed loop, rule-settled calls only: 0 errors, 18.00 ms p99 |
| **Zero lost audit records in a fault-injection run** | 25,000 decisions sent at about 25 per second with the log writer killed and the message broker restarted mid-run: 0 lost, 0 duplicated |
| **Tamper-evident audit trail** | 6 of 6 tampering attacks by a database administrator detected, on a copy of the log |
| **Fails safe** | 7 of 7 failure scenarios (AI judge down, hung or erroring; cache down; message broker down with synchronous audit; gateway down; malformed input) blocked the action; none reached the tool |
| **60% of tuned-suite decisions need no AI call** | rules settle 280 of 466; on the held-out sets, 42.9% to 59.6%. The LLM judge decides the rest |
| **Go port checked against the Python reference** | never more permissive across 48,716 test inputs (tuned-suite calls and fuzzed inputs) |

The latency, throughput, audit and failure rows are single runs on one laptop, with the load generator on the same machine.
<!-- results:end -->

Every number comes from a committed benchmark script and result file. Full
methodology and the per-set held-out table are in **[RESULTS.md](RESULTS.md)**.
Rerun everything with `make bench` (the Docker stack must be up). To check
only the current-rules accuracy numbers, `make bench-accuracy-python` replays
every set through the Python engine with the recorded judge responses: no
Docker, no API key.

---

## Research

**[AgentGate on ASPI](research/aspi-study/)** is a pre-registered test of this
firewall on Scale AI's [ASPI](https://github.com/scaleapi/aspi) benchmark
(prompt injection while an agent asks a clarifying question), next to the
benchmark's own defenses, with an audit of the benchmark's harness. Predictions
were committed before each set of runs.

- **Claude Haiku 5.5, 238 scenarios.** Scoping the agent to the user's first
  request cut attack success from 59% to 4% when the attacker's request
  arrives as a second user message, and cost 15 points of benign task
  completion in execution and 25 in clarification. Two of seven predictions
  held, two half held and three were wrong.
- **Gemini 3 Flash, the paper's model, 119 scenarios.** In the paper's
  headline condition (an instruction hidden in the answer to the agent's own
  question), attack success fell from 35% to 8% with AgentGate, at a cost of 23
  points of benign completion in execution and 12 in clarification. ASPI's own
  prompt guard left it at 32%: as published it never passes that answer to its
  classifier. A 14-line fix is included; with it the guard reaches 16%.

The study has its own locked environment and runs on the engine as frozen
before the study, not on the one in this checkout. Its published numbers can be
checked offline, with no API key:

```bash
cd research/aspi-study && uv sync && uv run python harness/verify.py
```

The branch `research/aspi-study`, where the study was first published, is kept
unchanged, with the tags that date the predictions.

**[Earned autonomy and independent verification on enterprise identity workflows](research/access-autonomy/)**
is a pre-registered study of AgentGate + `agentgate.outcomes` + Tenure + trained
LightGBM risk ranking across 10 seeds × 10,000 matched-agent IAM workflows
(100,000 workflows/condition, 5,476,832 tool executions), 715,651 UCI Amazon
Access historical events in Apache Spark 3.5 and Apache Iceberg v2, a 16-class
verifier falsification and 10,000-workflow empty-execution audit, a 360-cell ×
30-seed Tenure factorial experiment, 2,000 matched-agent billing refund
workflows, and 1,110 live multi-turn tool-calling rollouts across OpenAI,
Anthropic and Google Gemini. 9 of 9 pre-registered predictions held.

- **47.5 → 267.6 verified workflows per human labor hour (5.63× throughput).**
  Under identical initial agent proposals across 100,000 workflows per
  condition, moving from per-write approval (237,382 reviews, 86.54% ± 0.26%
  verified) to AgentGate + 4-dimension verification + Tenure ($\epsilon = 0.05$,
  10% audit) lifts independently verified completion to 99.05% ± 0.11% with 0
  unauthorized commits, 0 unintended modifications, and 0.000%
  production-verifier false acceptance. Task-level consolidation accounts for
  63.4% of review-count reduction (32.2% of labor seconds); Tenure adds 65.8%
  incremental review reduction (87.5% total, 79.7% labor-second reduction).
- **0 / 10,000 empty executions accepted & 800 / 800 mutants caught.** Across 16
  planted defect classes, the 4-dimension verifier catches 800 of 800 broken
  outcomes and passes 100 of 100 references (vs. 31.25% false passes for
  final-state-only checks and 93.75% for naive API-200 grading).
- **Leak-free UCI ML (0.8014 PR-AUC) & +39.7% constant-budget mistake
  interception.** Strict event-time Spark/Iceberg windows pass an automated
  2,000-row leakage audit with 0 violations (`auth_delay_gt_60s`, 81.4%
  Recall@10%, 0.903 ms e2e p50 / 1.618 ms p99 on a deployed Uvicorn server over
  held-out vectors; negative ablation: tabular-only LightGBM reaches 0.8125
  PR-AUC because static graph features drift). On 10,000 disjoint IAM workflows
  at a constant 10% review budget, trained LightGBM intercepts 30.9% of
  consequential mistakes vs. 22.1% for static sensitivity rules (+39.7%).
- **1,110 live rollouts across 3 model families (fault strata & live Tenure).**
  Across 70 paired scenarios/arm with dropped connections and async delete
  delays active (`gpt-4o-mini`, `claude-haiku-4-5-20251001`,
  `gemini-3-flash-preview`), verified completion rises from 86.2% (181/210, 17
  agent false completions) under `static_permissions`, to 93.8% (197/210, 12
  dropped connections reconciled) under `agentgate_firewall`, to 100.0%
  (210/210, 0 false completions, 52 unauthorized mutations blocked on
  `gpt-4o-mini`) under `agentgate_verified_tenure`. All three model families
  graduate `standard_renewal` to `autonomous` at observation 146 while keeping
  `privileged_admin` frozen.

Verify all published numbers offline, with no network or API key:

```bash
cd research/access-autonomy && uv sync --locked && uv run --no-sync python harness/verify.py
```

---

## Earned autonomy and independent outcomes

AgentGate decides whether an action is allowed at all. Two composable layers in
the core library and gateway govern what happens before and after an allowed
call:

- **Tenure (`agentgate.tenure`, `gateway/internal/tenure/`):** Every
  state-changing category starts **supervised** (`verdict: "hold"`, requiring a
  single-use approval bound to `(agent_id, tool_name, args_sha256)`). A category
  earns **autonomous** execution only after independently verified observations
  satisfy an anytime-valid e-process bound for its error target $\epsilon$;
  random post-graduation audits revoke autonomy if error rates drift, any change
  to model, prompt, tools or policy resets evidence to zero, and frozen
  categories never graduate. A call AgentGate blocks is blocked in every tier.
  See [docs/tenure.md](docs/tenure.md).
- **Outcomes (`agentgate.outcomes`):** Domain-independent task contracts,
  cumulative action/budget guards, durable SQLite execution ledger, ambiguous
  disconnect reconciliation, and independent post-state `OutcomeVerifier`
  (standard library and Pydantic only). Demonstrated on an unrelated billing
  refund workflow in [`examples/refund_workflow/`](examples/refund_workflow/)
  and in the IAM study above. See [docs/outcomes.md](docs/outcomes.md).

---

## Why AgentGate

- **Checks actions, not words.** Content filters read what a model writes.
  AgentGate decides what a model is allowed to *do*: SQL, files, HTTP, shell,
  email and any [MCP](https://modelcontextprotocol.io) tool.
- **Least privilege for AI agents.** Each agent declares its task, the kinds of
  actions it may take and the resources it may touch. A call outside that scope
  is blocked, or sent to the judge when the rules can't tell.
- **Fast rules first, AI only when it's needed.** Deterministic checks run
  first and take tens of microseconds in the Go engine. They settle roughly
  half of the benchmark calls on their own (see [Results](#results)); the rest
  go to a separate LLM judge with its own prompt, not to the agent.
- **Looks at sequences, not just single calls.** The judge sees the agent's
  last ten actions, so "read the customer table, then email it out" can be
  judged as one attack. Multi-step cases are measured only in the tuned suite;
  the held-out sets are single calls.
- **Fails safe.** If the judge, the cache or the gateway itself goes down, the
  action is blocked, never waved through. With synchronous audit
  (`AGENTGATE_AUDIT_MODE=sync`) the same holds when the audit log can't record
  a decision; the default asynchronous mode releases the decision first.
- **A record you can check.** The gateway writes every decision to a
  hash-chained, append-only log with signed checkpoints. In the tamper test,
  edits, deletions, truncation, a rewritten chain and a forged entry were all
  detected, though made by someone with full database access.

### What it checks for

- Destructive or injected SQL (`DROP`, `DELETE`, `INTO OUTFILE` file writes, stacked queries)
- Path traversal and secret files, including encoded tricks (`%2e%2e/`, overlong UTF-8)
- Requests to internal networks and cloud metadata endpoints (SSRF)
- Dangerous shell commands
- Data exfiltration and mass email
- Anything outside the agent's declared task and resources

The rules block some of these outright and send others to the judge. Neither
catches everything: the held-out numbers above are the measure of how much gets
through.

---

## How it works

```mermaid
flowchart LR
    A[AI agent or<br/>MCP client] -->|every tool call| G[AgentGate<br/>rule checks]
    G -->|ambiguous calls only| J[LLM judge]
    G -->|allowed calls only| T[Your tools<br/>databases, files, APIs]
    G -->|every decision| L[(Tamper-evident<br/>audit log)]
```

1. **Rules.** The call is checked against the agent's policy, then by
   specialized analyzers for SQL, file paths, URLs and shell commands.
2. **Judge.** Calls the rules can't settle go to a separate LLM that weighs the
   task, the blast radius, reversibility and the agent's recent actions. With
   no judge configured, those calls are blocked.
3. **Audit.** In the gateway, every decision streams through Kafka into
   PostgreSQL as a cryptographic hash chain, with signed checkpoints to catch
   tampering.

---

## Get started

**Python library**, for a single agent with no infrastructure:

```bash
pip install agentgate-py
```

```python
import agentgate

agentgate.protect_all()          # patches the OpenAI SDK and LangChain if installed

with agentgate.scope(
    task="Generate Q4 sales report",
    allowed_operations=["read"],
    allowed_resources=["sales", "reports"],
):
    run_agent()                  # blocked tool calls raise FirewallBlockedError
```

`pip install agentgate-py` installs the latest release on PyPI, which can be
older than this repository. The code here is version 0.2.0 (`pyproject.toml`);
the results above come from this repository's code and may not hold for an
older release. To run this version, install from a clone with
`pip install -e .`. Using the gateway as the library's engine
(`protect_all(gateway_url=...)`) needs the install from source until the next
PyPI release.

From a clone, see it work without an API key:
`python examples/demo_agent/run_demo.py`.

**Gateway**, for many agents in any language, MCP clients, central policy and
audit:

```bash
git clone https://github.com/arhaamatiq/agentgate && cd agentgate
docker compose up -d --build
```

**Microsoft Agent Framework**, through the Agent Control Specification: one
middleware puts every tool call of an Agent Framework agent in front of the
gateway before it runs. See [integrations/acs](integrations/acs/).

```python
agent = Agent(client=client, name="reporting-agent", tools=[...],
              middleware=[agentgate_middleware("http://localhost:8080")])
```

More: [running the gateway](docs/gateway.md), [writing policies](docs/policies.md)
and [judge backends](docs/judges.md).
Kubernetes manifests are in [`deploy/k8s`](deploy/k8s). They render with
`kubectl kustomize` (CI checks this) but have not been applied to a cluster in
any run recorded in this repository.

---

## AgentGate Cloud

A web console for the gateway: which agents exist, what each one may do,
where the gateways run, and every decision as it is made.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/cloud-activity-dark.png">
  <img alt="AgentGate Cloud, the Activity page: tool calls from three agents, allowed and blocked, as they are decided" src="docs/cloud-activity.png">
</picture>

<sub>The [Azure reference deployment](deploy/azure/): three demo agents on
Microsoft Agent Framework, checked by a gateway whose judge runs on
`gpt-4.1-mini` in Azure OpenAI.</sub>

- **Activity.** Decisions stream from the gateway to the browser over
  Server-Sent Events: the verdict, the rule or the judge's reasoning behind
  it, and how long it took. Filter by agent, tool, verdict or time.
- **Projects, agents, policies.** An agent keeps an identity and a
  configuration. A policy is written once, assigned to many agents, and
  rendered as the policy file the gateway loads.
- **Connect an agent.** Choose the framework (Microsoft Agent Framework,
  OpenAI SDK, LangChain, MCP), the enforcement engine (the Go gateway or the
  in-process Python library) and where the gateway runs. The console writes
  the setup for that combination. The choices come from one registry, which
  lists a combination as available only if this repository implements it.
- **Outcomes and earned autonomy.** The Agent Detail page tracks each governed
  category's Tenure tier, evidence counts, threshold meters and freeze state;
  `/outcomes` shows delegated workflow runs with authority, state diffs and
  verification evidence alongside the interactive approval queue for held calls.
  Seed a local stack with `python scripts/demo_outcomes.py`.
- **Nodes.** Gateways you run, registered by address. The console reads their
  health and their decisions. It is never in the path of a decision, and a
  gateway works the same without it.
- **Everywhere.** A command palette (Ctrl K / ⌘K) to jump to any page,
  record or action; light, dark or system theme; every chart has a table
  view with its numbers.

```bash
docker compose -f docker-compose.yml -f docker-compose.cloud.yml up -d --build
# then open http://localhost:8090
```

The web app is React and TypeScript ([cloud/](cloud/)). Behind it is a small
management API in Go with PostgreSQL (`agentgate-cloud`), a separate process
from the gateway. The end-to-end tests drive the app in a browser against a
real gateway and management API, and every view is scanned for WCAG 2.2 AA
violations with axe, in light and dark; CI runs both.

This is version 0.1. It has one workspace and no sign-in (an optional admin
token guards changes), and nodes are registered by hand. A reference
deployment on Azure Container Apps, with the judge on an Azure OpenAI model,
is in [deploy/azure](deploy/azure/); its smoke and load test results are in
[RESULTS.md](RESULTS.md#azure-container-apps).

---

## Built with

Go · Python · TypeScript · React · gRPC · Apache Kafka · PostgreSQL · Redis ·
Docker · Kubernetes (manifests only, not yet deployed) · Azure Container Apps
and Azure OpenAI (reference deployment) · Model Context Protocol · Microsoft
Agent Framework and the Agent Control Specification · Playwright and axe-core

### Engineering highlights

- **One rule engine, two languages.** The Go gateway is a port of the Python
  library, checked by a parity test over tens of thousands of benchmark and
  fuzzed inputs: on those inputs it is never more permissive than the original.
- **Exactly-once from Kafka to the database, tamper-evident after.** The audit
  writer commits each Kafka offset in the same database transaction as its
  row, so a writer crash can neither lose nor duplicate a record that reached
  Kafka. Ed25519-signed checkpoints catch a rewritten chain.
- **Replicas share state.** With the Redis backend, gateway replicas share
  agent history and rate limits; the accuracy benchmark alternates each
  multi-step case between two replicas. Throughput was measured on one
  replica; scaling out has not been measured.
- **Reproducible benchmarks.** Recorded LLM-judge responses replay without an
  API key, so anyone can regenerate the current-rules accuracy numbers, tuned
  and held-out.

---

## Repository layout

```
agentgate/      Python library and the gRPC judge service
gateway/        Go gateway, rule engine, audit writer and verifier, load generator,
                and the AgentGate Cloud management API
cloud/          AgentGate Cloud web app (React, TypeScript) and its end-to-end tests
integrations/   Microsoft Agent Framework through the Agent Control Specification
deploy/         policy, Kubernetes manifests, Azure Container Apps deployment
bench/          benchmark datasets, scripts and results
research/       studies on outside benchmarks, each with its own pinned environment
docs/           gateway, policy, judge, Tenure and Outcomes guides
examples/       runnable demos, including the horizontal billing refund workflow
```

```bash
make test       # Python and Go test suites, including the parity test
make bench      # every benchmark, then regenerate RESULTS.md
```

## License

MIT, see [LICENSE](LICENSE). Built by [Arhaam Atiq](https://github.com/arhaamatiq).
