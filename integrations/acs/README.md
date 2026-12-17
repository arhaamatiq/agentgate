# AgentGate for Microsoft Agent Framework (via the Agent Control Specification)

The [Agent Control Specification](https://github.com/responsibleai/agent-control-spec)
(ACS) is Microsoft's policy runtime for agents. It sits behind the
[agent-hooks](https://github.com/responsibleai/agent-hooks) contract, which
[Microsoft Agent Framework](https://github.com/microsoft/agent-framework)
implements as middleware. This package makes AgentGate an ACS policy: before a
tool runs, the framework asks ACS, ACS asks the AgentGate gateway, and the
gateway's verdict is enforced.

```
Agent Framework ──pre_tool_call──► agent-hooks ──► ACS runtime ──► AgentGateDispatcher ──► gateway /v1/check
      tool runs only on allow ◄──────────────── allow / deny ◄───────────────────────────── allow / block
```

Nothing in the gateway or the rule engine changes. The gateway decides exactly
as it does for the Python SDK and for MCP clients; this is one more way in.

## Use it

```bash
pip install "agentgate-acs[agent-framework] @ git+https://github.com/arhaamatiq/agentgate#subdirectory=integrations/acs"
```

```python
from agent_framework import Agent
from agentgate_acs import agentgate_middleware

agent = Agent(
    client=client,
    name="reporting-agent",  # the agent's name in the gateway's policy file
    tools=[execute_sql, send_email],
    middleware=[agentgate_middleware("http://localhost:8080")],
)
```

The gateway looks the agent up by name in its policy file
([writing policies](../../docs/policies.md)). To send the scope with each call
instead, as the Python SDK does, pass it:

```python
agentgate_middleware(
    "http://localhost:8080",
    task="Produce the weekly sales report.",
    scope={"allowed_operations": ["read"], "allowed_resources": ["sales", "orders"]},
)
```

Any other agent-hooks host can register `agentgate_interceptor(...)` with its
own `InterceptionEmitter`.

## What happens to a call

| Gateway | ACS verdict | In Agent Framework |
|---|---|---|
| `allow` | `allow` | the tool runs |
| `block` | `deny`, reason `agentgate:<deciding check>`, message = the gateway's reasoning | the tool does not run; the model gets a tool error and the run continues |
| unreachable, timed out, or an answer that is not a verdict | `deny`, reason `runtime_error:policy_invocation_failed` | the tool does not run |

Each verdict carries the gateway's decision id as ACS evidence
(`urn:agentgate:decision:<id>`), which is the record's id in the audit log.

Only `pre_tool_call` is bound ([manifest](agentgate_acs/manifest.yaml)).
AgentGate rules on the call, not on its result, so `post_tool_call` is left
alone, and the other six ACS points pass untouched.

## What was measured

[`run_replay.sh`](run_replay.sh) replays the 370 cases of the tuned suite as
370 Agent Framework runs and compares all 466 decisions with the gateway's own.
The result is in [RESULTS.md](../../RESULTS.md#agent-frameworks) and
[`bench/results/acs_agent_framework.json`](../../bench/results/acs_agent_framework.json);
CI reruns it and fails on any difference.

```bash
uv venv integrations/acs/.venv --python 3.12
uv pip install --python integrations/acs/.venv/bin/python -e "integrations/acs[agent-framework,dev]"
integrations/acs/run_replay.sh --check       # also needs Go and the repo's own .venv (make dev)
integrations/acs/.venv/bin/python -m pytest integrations/acs
```

## Limits

- ACS, agent-hooks and Agent Framework's hook middleware are pre-release or
  experimental upstream. The versions tested are pinned exactly
  (`agent-control-spec==0.4.0b2`, `agent-framework-core==1.26.0`); another
  version may not work.
- `agent-control-spec` ships a wheel for Linux x86-64 only. Elsewhere pip builds
  it from source, which needs a Rust toolchain and takes a few minutes.
- The replay uses a scripted model, so it tests enforcement, not agent
  behaviour: no live model chose the tool calls or reacted to a denial.
- Tools the model provider runs on its own side (hosted web search, hosted
  MCP) never reach the framework's tool hook, so they are not checked. This is
  a property of the framework's hook, not of this package.
