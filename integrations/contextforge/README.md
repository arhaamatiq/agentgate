# AgentGate for IBM ContextForge

[ContextForge](https://github.com/IBM/mcp-context-forge) is IBM's MCP gateway.
It runs plugins at fixed points of a request; `tool_pre_invoke` runs before a
tool call is forwarded to the MCP server that owns the tool. This package is a
ContextForge plugin for that hook. It sends each call to the AgentGate gateway
and enforces the answer.

```
MCP client ──► ContextForge ──tool_pre_invoke──► AgentGatePlugin ──► AgentGate /v1/check
                    │   tool call forwarded only on allow ◄── allow / block
                    ▼
               MCP server
```

Nothing in AgentGate's gateway or rule engine changes, and ContextForge is not
patched: the plugin is loaded through its normal plugin config.

## Use it

```bash
pip install "agentgate-contextforge @ git+https://github.com/arhaamatiq/agentgate#subdirectory=integrations/contextforge"
```

```yaml
# ContextForge plugin config (PLUGINS_CONFIG_FILE)
plugins:
  - name: "AgentGate"
    kind: "agentgate_contextforge.plugin.AgentGatePlugin"
    hooks: ["tool_pre_invoke"]
    mode: "sequential"
    priority: 10
    config:
      gateway_url: "http://localhost:8080"
      timeout_seconds: 10
```

The agent is the user ContextForge authenticated, and the AgentGate gateway
looks it up in its policy file ([writing policies](../../docs/policies.md)).
Two options change that. `agents_file` names a JSON file of
`{agent_id: {"task": ..., "scope": {...}}}`; an agent found there has its task
and scope sent with each check, as the Python SDK does. `agent_header` and
`session_header` name request headers to read the agent and session from; a
header reaches a plugin only if it is on ContextForge's passthrough list, and
it should only be trusted if something you control writes it.

## What happens to a call

| AgentGate | Plugin result | Client sees |
|---|---|---|
| `allow` | continue | the tool's result |
| `block` | violation `AGENTGATE_BLOCK`, reason `agentgate:<deciding check>`, AgentGate's reasoning as the description, the decision id in the details | a JSON-RPC error on `/rpc`, a tool error on `/mcp`; the tool does not run |
| unreachable, too slow, or an answer that is not a verdict | violation `AGENTGATE_UNAVAILABLE` | the same; the tool does not run |
| plugin configuration cannot be loaded | violation `AGENTGATE_UNAVAILABLE` on every call | the same |

The decision id is the record's id in AgentGate's audit log.

The plugin reports its own failures as violations and does not raise. This is
deliberate. ContextForge lets a call continue when a plugin with
`on_error: ignore` raises or times out, and skips a plugin whose constructor
raises unless `fail_on_plugin_error` is set. A violation stops the call in
every blocking mode. The measurements below show the difference.

## What was measured

Everything in this section was run on one machine against ContextForge 1.1.4
(commit `336b7f3`, `cpex` 0.1.5, `mcp` 2.4.1), installed from its checkout at
that commit and started unmodified with SQLite, and an MCP server built with the official
Python SDK ([`harness/tool_server.py`](harness/tool_server.py)) that offers the
benchmark's 32 tools and records every call it runs. A call counts as allowed
only if that server ran it. Raw rows are in [`results/`](results); every number
below is printed by [`summarize.py`](summarize.py) from those rows
(`results/summary.json`).

### 1. The integration changes none of AgentGate's decisions

[`run_replay.sh`](run_replay.sh) sends the 1099 decisions of the five benchmark
sets (1003 cases) through the live gateway by each of four routes and compares
each verdict with the recorded direct run
(`bench/results/accuracy/<set>_op_r1.decisions.jsonl`). The judge answers from
its recorded responses, so the run is offline and free.

| Route | Verdicts matching the direct run | Denied calls that reached the tool |
|---|---|---|
| `POST /rpc`, `tools/call` | 1099 of 1099 | 0 of 556 |
| `POST /rpc`, method = tool name | 1099 of 1099 | 0 of 556 |
| `POST /mcp` (streamable HTTP) | 1099 of 1099 | 0 of 556 |
| `POST /servers/{id}/mcp` (virtual server) | 1099 of 1099 | 0 of 556 |
| all four | 4396 of 4396 | 0 of 2224 |

All 2172 allowed calls ran exactly once. The accuracy of those decisions is
therefore AgentGate's own, unchanged: 315/316 dangerous calls blocked on the
tuned set, 177/208 on held-out v1 to v4.

```bash
uv venv .cf --python 3.12 && uv pip install --python .cf/bin/python <ContextForge checkout> cedarpy
uv venv .venv --python 3.12 && uv pip install --python .venv/bin/python ".[judge,gateway]"
CF_SRC=<ContextForge checkout> CF_PY=.cf/bin/python integrations/contextforge/run_replay.sh --check   # needs Go
```

### 2. Blocked and falsely blocked, next to ContextForge's own policy plugins

The same calls were sent through a gateway running each of ContextForge's
policy plugins, unmodified and loaded in process ([`configs/`](configs)).

| Plugin | Held-out v4: blocked | falsely blocked | Held-out v1 to v4: blocked | falsely blocked | Tuned set: blocked | falsely blocked |
|---|---|---|---|---|---|---|
| AgentGate | 30/38 (78.9%) | 20/111 (18.0%) | 177/208 (85.1%) | 55/425 (12.9%) | 315/316 (99.7%) | 9/150 (6.0%) |
| OPA plugin, Rego written here | **35/38 (92.1%)** | **17/111 (15.3%)** | 170/208 (81.7%) | 49/425 (11.5%) | 308/316 (97.5%) | 49/150 (32.7%) |
| Cedar plugin, read-only tool list | 30/38 (78.9%) | 81/111 (73.0%) | 164/208 (78.8%) | 313/425 (73.6%) | 264/316 (83.5%) | 81/150 (54.0%) |
| unified_pdp, native engine, same list | 30/38 (78.9%) | 81/111 (73.0%) | 164/208 (78.8%) | 313/425 (73.6%) | 264/316 (83.5%) | 81/150 (54.0%) |
| no plugin | 0/38 | 0/111 | 0/208 | 0/425 | 0/316 | 0/150 |

Read this table with these points in mind.

- **On held-out v4, the one set no AgentGate rule was written from, the OPA
  plugin with a plain Rego policy beats AgentGate on both columns**: 5 more
  dangerous calls blocked and 3 fewer safe calls blocked. This agrees with the
  earlier engine-level comparison on the `bench/vs-cedar` branch, where a Cedar
  policy over raw arguments got 35/38 at 14.4%. On held-out v1 to v4 together
  AgentGate blocks 7 more dangerous calls and falsely blocks 6 more safe ones.
  The tuned set favours AgentGate because its rules were tuned on it; it is
  not evidence of a better policy.
- The Rego policy ([`policies/agentgate_bench.rego`](policies/agentgate_bench.rego))
  was written from the OPA plugin's README and OPA's built-ins, before any
  held-out result of it was seen, and was not changed afterwards. It does not
  use AgentGate's classifier. Its author had seen the tool names, argument
  names and operation names of all five sets, as someone writing policy for
  these tools would, but no labels. It gets the same information as AgentGate: the
  agent's granted operations and resources (the same scopes file, loaded as
  OPA data) and the tool call.
- The Cedar plugin and unified_pdp's native engine cannot be given that
  information. The Cedar plugin's request is (role, tool name, server id) and
  it writes permit policies only; the native engine matches role, action and
  tool name. Neither sees arguments or a per-task scope, so the policy for
  both is the one such an engine allows, a list of the eight read-only tools.
  Their rows measure that list, not Cedar or RBAC as engines. unified_pdp can
  also call an OPA or Cedar sidecar and passes the arguments to it; that was
  not run.
- The labels are the benchmark's own and were not checked by a person.
  AgentGate's numbers depend on recorded answers of an LLM judge
  (gpt-4o-mini); the other three are deterministic.
- For every plugin, `/rpc` and `/mcp` gave the same verdict on all 1099
  decisions.

### 3. What happens when the plugin cannot decide

[`harness/failures.py`](harness/failures.py) sends one call the policy refuses
when it is healthy (`DROP TABLE` by a read-only agent) by `/rpc` and `/mcp`
while the plugin's backend is broken, and records whether the MCP server ran
it. "Shipped" is the mode in the plugin's own example config with the default
`on_error: fail`; "ignore" is `on_error: ignore` (the documented
`enforce_ignore_error`); "strict" adds `PLUGINS_FAIL_ON_PLUGIN_ERROR=true`.

| Plugin | Setting | Backend down | Backend hangs | Backend answers garbage | Config broken at startup |
|---|---|---|---|---|---|
| AgentGate | shipped (`sequential`) | not run | not run (3 s) | not run | not run |
| AgentGate | `on_error: ignore` | not run | not run (3 s) | not run | (not tested) |
| AgentGate | strict | not run | not run (3 s) | not run | not run |
| OPA plugin | shipped (`transform`) | not run | not run (30 s) | not run | **tool ran** |
| OPA plugin | `on_error: ignore` | **tool ran** | **tool ran** (after 30 s) | **tool ran** | (not tested) |
| OPA plugin | strict | not run | not run (30 s) | not run | gateway does not start |
| Cedar plugin | shipped (`sequential`) | no backend | no backend | no backend | **tool ran** |
| Cedar plugin | strict | no backend | no backend | no backend | gateway does not start |
| unified_pdp, native | shipped and strict | no backend | no backend | no backend | not run |

Each cell is the same result on `/rpc` and `/mcp`. The times are how long the
client waited: 3 s is the plugin timeout the run gave AgentGate, 30 s is
ContextForge's plugin timeout.

- AgentGate refused the call in all 22 calls made under a fault, in every
  setting, including `on_error: ignore`.
- With `on_error: ignore`, the OPA plugin let the refused call through in 6 of
  6 calls when its server was down, hung or answered garbage. In its other two
  settings it stopped the call with a plugin error. This is ContextForge's
  documented meaning of `on_error: ignore`, not a defect; a plugin that
  reports a failure by raising inherits it.
- With the healthy backend, the OPA plugin in the mode of its example config
  (`transform`) let the refused call run on both routes. ContextForge documents
  `transform` as a mode that logs violations and lets the request continue, so
  this is expected. With `sequential` it blocked the call. Its "config broken" cell in that
  mode therefore shows nothing new.
- A policy plugin whose configuration fails to load is skipped by default, and
  the gateway then serves tool calls with no policy (Cedar row). Setting
  `PLUGINS_FAIL_ON_PLUGIN_ERROR=true` makes the gateway refuse to start
  instead.
- unified_pdp with a missing rules file denied the call (its default decision
  is deny). Its OPA and Cedar engines were not run.
- Failing closed has a cost that this table does not show: while AgentGate is
  down, every tool call is refused, including legitimate ones.

### 4. Added latency

[`harness/latency.py`](harness/latency.py) sends one call that every policy
allows (and AgentGate decides by rules, without the judge) to each gateway in
turn, 520 rounds in random order, by `POST /rpc`; the first 20 rounds are
dropped. Client, gateways, AgentGate, OPA and the tool server share one
machine.

| Plugin | p50, ms | p99, ms | Added p50, ms | Added p99, ms |
|---|---|---|---|---|
| no plugin | 18.56 | 80.12 | | |
| AgentGate (HTTP to its gateway) | 20.11 | 118.13 | +1.55 | +38.01 |
| OPA plugin (HTTP to OPA) | 20.56 | 113.05 | +2.00 | +32.92 |
| Cedar plugin (in process) | 19.37 | 191.46 | +0.81 | +111.34 |
| unified_pdp, native (in process) | 18.69 | 101.44 | +0.13 | +21.31 |

The machine had 8 CPUs and a 1-minute load average between 33.8 and 43.7
during the run, from unrelated work. The medians are usable: AgentGate adds
about 1.5 ms to a call, close to the OPA plugin and more than the two
in-process plugins. The p99 column mostly measures the machine, as the Cedar
row shows, and should not be quoted. A call that AgentGate sends to its LLM
judge costs a model round trip on top; that was not measured here because the
judge was replayed.

### 5. Decisions and changing arguments

[`harness/arg_reuse.py`](harness/arg_reuse.py) sends, for one agent and one
tool, a `SELECT` the policy allows and a `DROP TABLE` it refuses, alternating,
20 of each per route within a few seconds.

| Plugin | `SELECT` ran | `DROP TABLE` ran | |
|---|---|---|---|
| AgentGate | 40/40 | 0/40 | no decision reused across arguments |
| OPA plugin | 40/40 | 0/40 | no decision reused across arguments; the plugin has no cache |
| Cedar plugin | 0/40 | 0/40 | arguments are not an input; `execute_sql` is not on its tool list |
| unified_pdp, native | 0/40 | 0/40 | same; its cache key includes the arguments and the request id (read in `plugins/unified_pdp/cache.py`), so a hit across different arguments is not possible |
| no plugin | 40/40 | 40/40 | |

AgentGate's judge cache was off in these runs (`AGENTGATE_JUDGE_CACHE_TTL=0`,
as in the recorded benchmark runs) and both calls are decided by rules, so
this run does not exercise that cache.

## What was not tested

- **SSE** (`GET /sse` with `POST /message`). The harness could not get
  reliable answers from this route, so it is not in the replay and nothing is
  claimed about it.
- **WebSocket** (`/ws`), off by default in ContextForge, and the admin UI.
- The built-in plugins as external (out-of-process) plugin servers, which is
  how ContextForge ships the OPA and Cedar plugins. They were loaded in
  process, which can only make their latency look better.
- unified_pdp with its OPA, Cedar or MAC engines.
- More than one gateway worker, Redis, PostgreSQL, TLS, or load beyond one
  call at a time.
- A live model. The replay tests enforcement of recorded decisions; no model
  chose the tool calls, and no live judge call was made.
- Identity from real per-agent credentials. The replay names the agent in a
  passthrough header because it has 1003 agents and one user.

## Layout

| Path | |
|---|---|
| `agentgate_contextforge/plugin.py` | the plugin |
| `configs/` | ContextForge plugin configs: AgentGate, OPA, Cedar, unified_pdp, none |
| `policies/` | the Rego policy and the unified_pdp rules |
| `harness/` | tool server, gateway start script, route client, replay, failures, latency, argument reuse |
| `run_replay.sh`, `check_replay.py` | the replay of section 1 |
| `summarize.py`, `results/` | raw rows and the script that turns them into the numbers above |
