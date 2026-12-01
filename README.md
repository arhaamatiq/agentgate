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
it runs**. Most calls are decided in under a millisecond. Dangerous ones never
reach your systems, and every decision lands in an audit log that can't be
quietly rewritten.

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
methodology in **[RESULTS.md](RESULTS.md)**; rerun everything with `make bench`.

---

## Why AgentGate

- **Checks actions, not words.** Content filters read what a model writes.
  AgentGate decides what a model is allowed to *do*: SQL, files, HTTP, shell,
  email and any [MCP](https://modelcontextprotocol.io) tool.
- **Least privilege for AI agents.** Each agent declares its task, the kinds of
  actions it may take and the resources it may touch. Everything else is blocked.
- **Fast rules first, AI only when it's needed.** Deterministic checks settle
  most calls in microseconds. Genuinely ambiguous ones go to a separate LLM
  judge, never the agent's own model.
- **Catches multi-step attacks.** The judge sees the agent's recent actions, so
  "read the customer table, then email it out" is caught as one attack.
- **Fails safe.** If the judge, the cache or the gateway itself goes down, or
  the audit log can't record a decision, the action is blocked, never waved
  through.
- **Proof, not promises.** Every decision is written to a hash-chained,
  append-only log with signed checkpoints. Edits, deletions and forged entries
  are detected, even by someone with full database access.

### What it stops

- Destructive or injected SQL (`DROP`, `DELETE`, `INTO OUTFILE` file writes, stacked queries)
- Path traversal and secret files, including encoded tricks (`%2e%2e/`, overlong UTF-8)
- Requests to internal networks and cloud metadata endpoints (SSRF)
- Dangerous shell commands
- Data exfiltration and mass email
- Anything outside the agent's declared task and resources

---

## How it works

```mermaid
flowchart LR
    A[AI agent or<br/>MCP client] -->|every tool call| G[AgentGate<br/>rules, under 1 ms]
    G -->|ambiguous calls only| J[LLM judge]
    G -->|allowed calls only| T[Your tools<br/>databases, files, APIs]
    G -->|every decision| L[(Tamper-evident<br/>audit log)]
```

1. **Rules.** The call is checked against the agent's policy, then by
   specialized analyzers for SQL, file paths, URLs and shell commands.
2. **Judge.** Calls the rules can't settle go to a separate LLM that weighs the
   task, the blast radius, reversibility and the agent's recent actions.
3. **Audit.** Every decision streams through Kafka into PostgreSQL as a
   cryptographic hash chain, with signed checkpoints to catch tampering.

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
    run_agent()                  # out-of-scope tool calls raise FirewallBlockedError
```

See it work without an API key: `python examples/demo_agent/run_demo.py`.

**Gateway**, for many agents in any language, MCP clients, central policy and
audit:

```bash
git clone https://github.com/arhaamatiq/agentgate && cd agentgate
docker compose up -d --build
```

More: [running the gateway](docs/gateway.md) and [writing policies](docs/policies.md).

---

## Built with

Go · Python · gRPC · Apache Kafka · PostgreSQL · Redis · Docker · Kubernetes ·
Model Context Protocol

### Engineering highlights

- **One rule engine, two languages.** The Go gateway is a port of the Python
  library, verified by a parity test over tens of thousands of real and fuzzed
  inputs: it is never more permissive than the original.
- **Exactly-once, tamper-evident audit.** Each Kafka offset is committed in the
  same database transaction as its row, so a crash can neither lose nor
  duplicate a decision. Ed25519-signed checkpoints catch a rewritten chain.
- **Horizontally scalable.** Gateway replicas are stateless and share agent
  history and rate limits through Redis.
- **Reproducible benchmarks.** Recorded LLM-judge responses replay without an
  API key, so anyone can regenerate the accuracy numbers.

---

## Repository layout

```
agentgate/   Python library and the gRPC judge service
gateway/     Go gateway, rule engine, audit writer and verifier, load generator
deploy/      policy, Kubernetes manifests
bench/       benchmark datasets, scripts and results
docs/        gateway and policy guides
```

```bash
make test       # Python and Go test suites, including the parity test
make bench      # every benchmark, then regenerate RESULTS.md
```

## License

MIT, see [LICENSE](LICENSE). Built by [Arhaam Atiq](https://github.com/arhaamatiq).
