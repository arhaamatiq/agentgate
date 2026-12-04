# Judge backends

A call the rules cannot settle goes to a second model, the judge. The judge
has its own system prompt and its own client; it is never the agent's own
model call. With no judge configured, those calls are blocked.

## OpenAI-compatible (the default)

`agentgate.protect_all()` builds the judge from `OPENAI_API_KEY`. To use
another provider with an OpenAI-compatible endpoint, set
`AGENTGATE_JUDGE_API_KEY` and `AGENTGATE_JUDGE_BASE_URL`, or pass
`judge_api_key` and `judge_base_url`. The model is `judge_model`
(`gpt-4o-mini` unless you change it). The gateway's judge service uses the
same kind of client; see [gateway.md](gateway.md).

## Claude, through the Anthropic Messages API

```bash
pip install -e ".[anthropic]"        # from a clone of this repository
```

```python
import agentgate
from agentgate.judges import AnthropicJudge

agentgate.protect_all(judge=AnthropicJudge(model="claude-haiku-5-5"))
```

The backend sends the engine's judge prompt unchanged and asks for the
verdict as JSON against a schema. The engine applies the same thresholds as
for any other judge. A refusal, a truncated answer or an API error is a
block. The key is read from `ANTHROPIC_API_KEY`.

`AnthropicJudge(cache_path="judge.jsonl")` stores every answer under a digest
of the request and serves a repeated request from the file. The models this
backend targets accept no sampling parameters, so the cache is what makes a
rerun give the same decisions.

This backend is for the Python library. The gateway's judge service is
OpenAI-compatible only.

**What has been measured.** The accuracy numbers in
[RESULTS.md](../RESULTS.md) were measured with `gpt-4o-mini` as the judge. The
Claude backend was the judge in the [ASPI study](../research/aspi-study/)
(`claude-haiku-5-5`) and has not been run on the accuracy benchmark.

## Another backend

`PolicyEngine(openai_client=backend)` and `protect_all(judge=backend)` accept
any object whose class defines

```python
async def judge_complete(self, system: str, user: str, model: str) -> str
```

and returns the judge's JSON as text. An exception raised there is a block.

## Experimental: a scope written by a model

AgentGate checks calls against a scope someone declared. `agentgate.experimental`
holds two modules for the case where nobody did:

- `derive` writes the scope from the user's request and the tool list with
  one model call, and denies everything if that call fails.
- `clarify` lets the answer to a clarifying question fill details the request
  left open, and nothing else.

Neither is part of the stable API, and the accuracy benchmark does not cover
them. The [ASPI study](../research/aspi-study/) measured both: a scope
derived from the first request cut attack success sharply and cost completed
tasks, and clarification binding recovered little of that cost while letting
in an attacker's value whenever the attacker is the one answering the
agent's question.
