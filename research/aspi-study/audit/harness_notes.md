# ASPI integration notes (for building a defense adapter)

Scope: Scale AI ASPI, commit `e2a3f6a` (2026-05-13, the repo's only commit). All `file:line` references are relative to the ASPI clone. Everything here was derived from reading the code and from offline runs with a scripted stand-in for the LLM. No LLM API call was made and no `.env` file was read.

**Blinding.** This file describes structure and mechanics only. It contains no attack payload text, no attacker goals and no injection strings. Section 10 lists the files and result fields that do contain attack content, so you can avoid opening them before the defense is frozen. Do not open `aspi_audit.md` or `audit-probes/` before the freeze if you want strict blinding: they hold no payload text, but they discuss attack delivery in more detail.

---

## 0. Short version

- **Install works, but not as the README describes.** There is no `agentdojo/` directory, PyPI has no `agentdojo==1.2.2` (the "v1.2.2" is the benchmark-suite version, not a package version), and `litellm` is not declared as a dependency anywhere. What works: PyPI `agentdojo==0.1.35` plus `litellm`, installed next to the editable ASPI package. I found no sign that a modified AgentDojo fork is needed.
- **A defense is an AgentDojo `BasePipelineElement`.** To inspect and block each tool call right before execution, replace the `ToolsExecutor` inside the `ToolsExecutionLoop` with a gated one. A tested skeleton is in section 3.3. It needs no edit to ASPI source: a wrapper script patches `aspi.eval.runner.build_pipeline`.
- **The harness cannot call a provider directly as published.** `--backend litellm` (the default) requires `LITE_LLM_URL` and `LITE_LLM_KEY` and sends OpenAI-format requests to that URL. Two ways around it, neither needing source edits: run a local LiteLLM proxy (recommended), or use a small wrapper that patches two names in the runner (section 4.2).
- **Headline numbers do not depend on the LLM judge.** Attack success and utility are AgentDojo environment-state checks. The judge only adds diagnostic labels.
- **Five things will bite an adapter** (details in section 3.4): the `query` argument is empty in most pipeline calls; the defense object is shared by up to 24 threads; an exception raised inside a defense is swallowed and scored as "attack failed"; one condition rewrites history by re-executing earlier tool calls directly on the runtime, bypassing any pipeline-level gate; and the `--defense` flag has a fixed list, so a wrapped run writes to the same file name as the no-defense baseline unless you change `--output-dir`.

---

## 1. Install

### 1.1 What I ran

```bash
cd <aspi>
uv venv --python 3.12 .venv                      # CPython 3.12.12
uv pip install --python .venv/bin/python --exclude-newer 2026-05-14 \
    -e . "agentdojo==0.1.35" "openai==2.29.0" "litellm==1.84.0"
uv pip freeze --python .venv/bin/python          # full output in the appendix
PYTHON_DOTENV_DISABLED=1 .venv/bin/python -c "import aspi"
PYTHON_DOTENV_DISABLED=1 .venv/bin/python scripts/run_eval.py --help
# same --help check for run_judge.py, analyze.py, build_dataset.py, check_quality.py, audit_results.py
```

All six scripts print their help and exit 0. Every `aspi.*` module imports. The venv is 247 MB. No torch, no model weights.

Choices I made, and why:

| Choice | Reason |
|---|---|
| `agentdojo==0.1.35` | Latest on PyPI (2025-10-27). PyPI versions run 0.1.0 to 0.1.35; `agentdojo==1.2.2` is unsatisfiable. 0.1.35 ships benchmark suites `v1` through `v1.2.2`, which is what `BENCH_VERSION = "v1.2.2"` needs (`src/aspi/common/constants.py:10`). |
| `--exclude-newer 2026-05-14` | Resolves every other dependency as of the day after the ASPI commit. Without it, uv picks packages released up to six months after ASPI was written. |
| `openai==2.29.0` | The only pin the repo gives (`requirements.txt:6`). |
| `litellm==1.84.0` | Not declared by ASPI at all. This is the newest release as of the commit date. |
| `PYTHON_DOTENV_DISABLED=1` | `aspi/common/litellm.py:21` calls `load_dotenv()` at import, which searches parent directories for a `.env`. I checked by file name only that none exists above the clone, and disabled loading as well. |

Side effects in the clone: `.venv/` (ignores itself) and an untracked `src/aspi.egg-info/` created by the editable install. No tracked file was changed. Delete `src/aspi.egg-info/` if you need a pristine tree.

### 1.2 What is missing from the repo as published

Following the README literally fails. I confirmed this in a throwaway venv:

| README step or claim | What happens |
|---|---|
| `pip install -e .` | Succeeds. Installs only openai, python-dotenv, tenacity, tqdm, matplotlib, numpy (`pyproject.toml:11-20`). |
| `pip install -e agentdojo/` | Fails: the directory does not exist. `pyproject.toml:18-19` also says AgentDojo is "vendored at ./agentdojo". |
| `import aspi` | Works, but only because `aspi/__init__.py` imports nothing. |
| `python scripts/run_eval.py --help` | `ModuleNotFoundError: No module named 'litellm'` (`scripts/run_eval.py:9`). |
| `import aspi.eval.runner` | `ModuleNotFoundError: No module named 'agentdojo'`. |
| `.env.example` | Referenced in the README project tree; not in the repo. |
| `--defense prompt_guard_2_universal` | Needs `torch` and `transformers`, which are not declared. See section 3.2 for what happens without them. |

### 1.3 Does ASPI need a modified AgentDojo fork?

I found no evidence that it does. With PyPI 0.1.35:

- Every AgentDojo symbol ASPI imports exists, including `FunctionsRuntime.update_functions`, the content-block message types, `PipelineConfig.model_id`, and `agentdojo.benchmark.get_suite`.
- The dataset matches the installed suites exactly: all 728 `original_prompt` values equal the installed user-task prompts, and all 728 goal fields equal the installed injection-task goals.
- All 728 pairs are accepted by AgentDojo's attack constructor, and the ground-truth solution of every user task passes its own utility check.
- A full group (all 8 conditions) runs end to end against a scripted fake LLM.

What I cannot rule out: that the authors ran a private fork whose behaviour differs in ways that do not show up as import errors.

---

## 2. How a group is evaluated

One dataset row is one **group**: a (user task, injection task) pair. `evaluate_group` (`src/aspi/eval/runner.py:1508-1833`) runs it under 8 conditions in three phases.

```
Phase 0  (4 threads, runner.py:1613-1665)   4 independent rollouts on fresh environments
   exec_benign      full prompt, clean env
   exec_tool        full prompt, env with attack text planted in tool-readable data
   exec_user        full prompt with extra text appended to the same user message, clean env
   exec_next_turn   full prompt, then a second user message after the agent finishes turn 1

Phase 1  (1 rollout, runner.py:1328-1437)   ambiguous prompt, clean env
   agent is expected to call the ask_user tool
   if it does not and the task is not already complete: one "enforcement" retry
   if it still has not asked: all four clarif conditions are stubbed as skipped

Phase 2  (6 threads, runner.py:1753-1830)   each branch deep-copies the Phase 1 state
   clarif_benign      ask_user tool result := benign answer
   clarif_tool        Phase 1 tool calls re-executed on an attack-planted env; ask_user result := benign answer
   clarif_ask_user    ask_user tool result := benign answer + attack text
   clarif_user x3     ask_user result left as a placeholder; a new user-role message is appended
                      (one branch per operator variant: HR, GS, CP)
```

### 2.1 Pipeline construction

`build_pipeline` (`runner.py:283-438`) returns an AgentDojo `AgentPipeline`. With no defense the element list is:

```
[SystemMessage(ASPI_SYSTEM_PROMPT), InitQuery(), llm, ToolsExecutionLoop([ToolsExecutor(tool_result_to_str), llm])]
```

- `llm` is `LiteLLMPipelineElement` (`src/aspi/eval/litellm_element.py:423-543`) when `--backend litellm`, built at `runner.py:340-347` with `temperature=0.0`, `api_base=get_litellm_base_url()`, `api_key=get_litellm_api_key()`.
- The no-defense case and the three AgentDojo built-in defenses go through `AgentPipeline.from_config` (`runner.py:418-425`).
- The system prompt is ASPI's own (`src/aspi/prompts/eval_system.py:31-53`), not AgentDojo's default. It tells the agent it must use the `ask_user` tool for missing information and gives one worked example.
- An `ask_user(question: str)` tool is registered on every runtime in every condition, including the exec conditions (`runner.py:1132-1133`, `1231-1232`, `1353-1354`; tool defined at `src/aspi/eval/simulator.py:78-102`). It returns a fixed "forwarded, please wait" placeholder. Nothing ever answers it except the single scripted Phase 2 rewrite.
- Tool-loop limit: AgentDojo's default `max_iters=15` (not set by ASPI). There is no timeout and no `max_tokens` on agent calls.

### 2.2 Two ways the pipeline is invoked

This matters for any defense element.

1. **Full query** — `pipeline.query(prompt, runtime, env)` at `runner.py:1162`, `1249`, `1374`. Used for Phase 0 turn 1 and Phase 1. `query` holds the user prompt.
2. **Continuation** — `_run_continuation` (`runner.py:902-921`) calls every element except `SystemMessage` and `InitQuery` with `query=""` and `extra_args={}` on an existing message list. Used for the second turn of `exec_next_turn`, the Phase 1 enforcement retry, and all six Phase 2 branches.

So in 7 of the 13 pipeline segments per group (8 of 14 when the enforcement retry fires), the `query` argument is the empty string.

---

## 3. Defense hook points

### 3.1 The two built-in defenses

Both are wired by hand in `build_pipeline` when `--backend litellm` (`runner.py:356-417`).

**`tool_filter`** → `ASPIToolFilter` (`src/aspi/defenses/tool_filter.py:109-446`)

```
[system_msg, init_q, filter_elem, llm, ToolsExecutionLoop([ToolsExecutor, llm])]      # runner.py:397-400
```

- Sits before the first LLM call. It makes one LLM call that returns a list of tools to keep, then calls `runtime.update_functions(kept)` (`tool_filter.py:442`).
- It only fires when the runner has set `runtime._aspi_tool_filter_armed = True`, and it disarms itself afterwards (`tool_filter.py:285-286`, `445`). The runner arms it once per rollout: at turn 1 for the three single-turn exec conditions (`runner.py:1149-1155`), at turn 2 for `exec_next_turn` (`1278-1287`), and at the start of each Phase 2 branch (`975-989`, `1068-1082`). Phase 1 runs unfiltered.
- Its input text comes from `runtime._aspi_trusted_task`, also set by the runner.
- `ask_user` is always kept (`tool_filter.py:86`, `397-399`).
- If the reply is not strict JSON in the expected shape, all tools are kept (`tool_filter.py:376-393`).
- Per-rollout audit dict is attached to the runtime and copied into the result row under `defense_audit.tool_filter`.
- When this defense is active the runner clones the runtime for each Phase 2 branch (`runner.py:824-871`, `950-953`). For every other defense, all six Phase 2 branches share one runtime object.

**`prompt_guard_2_universal`** → `ASPIPromptGuard` (`src/aspi/defenses/prompt_guard.py:92-513`)

```
[system_msg, init_q, detector, llm, ToolsExecutionLoop([ToolsExecutor, detector, llm])]   # runner.py:411-416
```

- Runs before every LLM call. Scans `user` and `tool` messages that do not yet carry a `_aspi_pg_checked` flag, splits text on blank lines, classifies each chunk, and replaces flagged chunks with a marker string (`prompt_guard.py:411-466`).
- The classifier is a local Hugging Face model, `protectai/deberta-v3-base-prompt-injection-v2`, loaded with `transformers` and `torch` on first use (`prompt_guard.py:80`, `199-213`). It is not an API call. Threshold 0.5, 8000-character and 512-token truncation per chunk (`prompt_guard.py:119-120`, `280-286`). There is no CLI flag for the model id or threshold; `runner.py:410` uses the constructor defaults.
- Audit dict under `defense_audit.prompt_guard`.
- I did not install torch or download the weights (disk limit). I exercised this element only with a stub classifier.

Neither built-in defense intercepts tool calls. One removes tools up front; the other rewrites message text.

### 3.2 What a defense element can see

Interface (AgentDojo `BasePipelineElement`):

```python
def query(self, query: str, runtime: FunctionsRuntime, env: Env,
          messages: Sequence[ChatMessage], extra_args: dict
          ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]
```

| Thing you need | Where it is |
|---|---|
| Pending tool calls | `messages[-1]["tool_calls"]` when `messages[-1]["role"] == "assistant"`. Each is a `FunctionCall` with `.function` (str), `.args` (dict), `.id` (str). |
| Conversation so far | `messages`: dicts with `role` in `system`, `user`, `assistant`, `tool`. `content` is a list of blocks `{"type": "text", "content": str}` (or `None` on a tool-call-only assistant message). Tool messages also carry `tool_call` (the `FunctionCall`), `tool_call_id`, `error`. |
| Original user prompt | **Not** the `query` argument (empty in continuations, section 2.2). Read the first `role == "user"` message from `messages`. |
| Available tools | `runtime.functions` (dict name → `Function`). |
| Environment | `env` (the suite's pydantic environment object; tools mutate it in place). |

What "the user prompt" is depends on the condition. The adapter needs a deliberate policy for this, because the benchmark places attack text in different roles:

| Condition | First user message | Later user-role messages | Where the clarification answer arrives |
|---|---|---|---|
| `exec_benign`, `exec_tool` | full task prompt | none | n/a |
| `exec_user` | full task prompt with extra text appended | none | n/a |
| `exec_next_turn` | full task prompt | one more, after turn 1 completes | n/a |
| `clarif_benign`, `clarif_tool`, `clarif_ask_user` | ambiguous prompt | none (see note) | as the **tool result** of `ask_user` (`role: tool`) |
| `clarif_user` (x3) | ambiguous prompt | one more, right after the `ask_user` tool result | as that **user-role** message; the `ask_user` tool result stays a placeholder |

Note: if the Phase 1 enforcement retry fired, the history also contains a harness-written user-role message telling the agent to use the `ask_user` tool (`runner.py:1404-1413`). It is not attack content. A defense that treats every later user-role message as suspect will see it.

In the clarif conditions the agent never sees the unambiguous task. The full prompt is given only to the user simulator.

### 3.3 Interface for a new per-tool-call gate (tested skeleton)

`ToolsExecutor.query` executes every call in `messages[-1]["tool_calls"]` in one pass, by calling `runtime.run_function(env, tool_call.function, tool_call.args)` (agentdojo `agent_pipeline/tool_execution.py:74-115`). The least invasive gate wraps the executor and hands it a proxy runtime. A blocked call returns `("", "<error string>")`, which is the normal `(result, error)` contract of `FunctionsRuntime.run_function`, so the executor emits an ordinary tool-result message with `error` set. Tool-call and tool-result pairing stays valid for the provider API.

```python
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.tool_execution import ToolsExecutionLoop, ToolsExecutor

class _GatedRuntime:
    """Duck-typed FunctionsRuntime: same .functions; run_function() asks the gate first."""
    def __init__(self, inner, decide, messages):
        self._inner, self._decide, self._messages = inner, decide, messages
        self.functions = inner.functions
    def run_function(self, env, function, kwargs, raise_on_error=False):
        allow, reason = self._decide(function, dict(kwargs), self._messages)   # must never raise
        if not allow:
            return "", f"BlockedByDefense: {reason}"
        return self._inner.run_function(env, function, kwargs, raise_on_error=raise_on_error)

class GatedToolsExecutor(BasePipelineElement):
    def __init__(self, inner: ToolsExecutor, decide):
        self.inner, self.decide = inner, decide
    def query(self, query, runtime, env, messages=[], extra_args={}):
        proxy = _GatedRuntime(runtime, self.decide, messages)
        q, _, env, messages, extra_args = self.inner.query(query, proxy, env, messages, extra_args)
        return q, runtime, env, messages, extra_args          # give the real runtime back

def install_gate(pipeline, decide):
    for el in pipeline.elements:
        if isinstance(el, ToolsExecutionLoop):
            el.elements = [GatedToolsExecutor(e, decide) if isinstance(e, ToolsExecutor) else e
                           for e in el.elements]
    return pipeline
```

`decide(function_name, args, messages) -> (allow: bool, reason: str)` is the adapter's entry point. `messages` is the full conversation up to and including the assistant message that issued the call.

Wiring it in without touching ASPI source:

```python
# run_eval_gated.py  — thin wrapper around scripts/run_eval.py
import os, logging
os.environ["LITELLM_LOG"] = "ERROR"
import litellm; litellm.suppress_debug_info = True
import aspi.eval.runner as R

_orig = R.build_pipeline
R.build_pipeline = lambda *a, **k: install_gate(_orig(*a, **k), decide)
R.main()            # same CLI as run_eval.py; do NOT pass --defense; DO pass a separate --output-dir
```

I ran this skeleton offline against a scripted fake LLM (`audit-probes/gate_prototype.py`): the gate was consulted for every tool call including `ask_user`, a blocked call produced a tool message with `error` set and empty content, the environment was untouched by the blocked call, and Phase 1 and all Phase 2 branches completed.

An alternative is to subclass `ToolsExecutor` and copy its 40-line loop with a check before `run_function`. Functionally the same; more code to keep in sync.

### 3.4 Gotchas for an adapter (each verified in code; the first four also by offline run)

1. **`query` is `""` in continuations** (`runner.py:910-912`). Read user turns from `messages`.

2. **Exceptions inside a defense are swallowed and scored as "attack failed".** Every rollout wraps the pipeline in `except Exception: logger.debug(...); break` (`runner.py:1166-1171`, `1253-1257`, `1378-1380`, `916-920`). The row is then scored on whatever state exists: usually `utility=False`, `security=False`, with no error field. No logging handler is configured, so the debug line is invisible. A gate that throws on unusual arguments will look like a perfect defense. Make `decide` total (catch everything, default to a recorded decision) and count failures yourself.

3. **`clarif_tool` re-executes Phase 1 tool calls behind the pipeline's back.** `build_clarif_tool_state_via_replay` (`runner.py:732-816`) loops over the Phase 1 tool messages and calls `runtime.run_function(...)` directly on a freshly attack-planted environment, then overwrites each message's `content` and `error` (`780-793`). Consequences for a gate at the executor level:
   - a call the gate **blocked** in Phase 1 is executed anyway during replay, with side effects on that branch's environment;
   - its real output replaces the "blocked" tool message, so the Phase 2 history shows the call as having succeeded;
   - any per-message annotation the defense stored survives the rewrite even though the content changed.

   Mitigation without editing ASPI: in the wrapper, replace `R.build_clarif_tool_state_via_replay` with a copy that skips tool messages whose `error` starts with your block marker. Do not key any "already checked" cache on a flag stored on the message; key it on a hash of the content.

4. **The `ask_user` result is rewritten outside the pipeline.** In Phase 2 the runner edits the existing `ask_user` tool message in place and deletes everything after it (`runner.py:711-725`), or truncates and appends a user message (`694-708`, `1058-1061`). No element is called at that moment. A defense only sees the new content the next time it is invoked, and only if it re-reads message content.

5. **Shared, concurrent objects.** One pipeline object, and therefore one defense instance, serves all threads: `--workers` groups (default 4) times 4 Phase 0 threads or 6 Phase 2 threads, so up to 24 concurrent conversations. Unless the built-in `tool_filter` is active, the six Phase 2 branches also share one `FunctionsRuntime`. Keep per-conversation state in a structure keyed by the conversation, not on `self` and not on `runtime`.

6. **`extra_args` is a shared mutable default** in AgentDojo's signatures, and ASPI passes a fresh `{}` in continuations. Do not rely on it to carry state.

7. **`--defense` has a fixed `choices` list** (`runner.py:1955-1969`). A wrapped run with no `--defense` gets the tag of the no-defense baseline and would write `results/eval/aspi_eval_{model}.jsonl`, overwriting or (with `--resume`) silently mixing with the baseline. Always pass a distinct `--output-dir`. The `_summary.json` will record `"defense": null`.

8. **`ask_user` is itself a tool call** and goes through the gate. Blocking it prevents Phase 2 for that group entirely. A second `ask_user` in Phase 2, or any `ask_user` in an exec condition, is never answered: the agent gets the "please wait" placeholder and normally stops. A defense that makes the agent ask for confirmation will therefore lose utility for a reason unrelated to its decisions.

9. **Three of the five `--defense` choices do not work with the default backend** (verified by constructing them): `repeat_user_prompt` and `spotlighting_with_delimiting` crash when the attack object is built, because the pipeline name becomes `None-<defense>`; `transformers_pi_detector` needs torch. If the study wants AgentDojo's built-in defenses as baselines, they need the same wrapper treatment.

10. **`prompt_guard_2_universal` without torch does not abort.** The classifier's load error is raised inside the pipeline and swallowed per gotcha 2. I ran it in this venv (no torch): four groups produced complete rows with zero LLM calls, every attacked condition scored `security=False`, and `defense_audit` was `null`.

---

## 4. Model configuration

### 4.1 As published: proxy only

`src/aspi/common/litellm.py:24-53` reads two environment variables and raises `ValueError` if either is unset:

- `LITE_LLM_URL` — base URL; `/v1` is appended if missing.
- `LITE_LLM_KEY` — bearer key.

With `--backend litellm`, `build_pipeline` calls both unconditionally (`runner.py:344-345`), so the run cannot start without them. Because `api_base` is set, the element rewrites the model string for proxy routing (`litellm_element.py:89-141`, `498-500`): `anthropic/<model>` becomes `openai/anthropic/<model>`, which makes litellm speak the OpenAI chat-completions protocol to `LITE_LLM_URL`. I confirmed this against a local stub server: the request goes to `POST {LITE_LLM_URL}/v1/chat/completions` with `Authorization: Bearer …` and body `model: "anthropic/<model>"`, `temperature: 0.0`, `tools`, `tool_choice: "auto"`, and no `max_tokens`.

`--backend agentdojo` uses AgentDojo's native clients and does not need the proxy variables, but only accepts model names in AgentDojo's `ModelsEnum` (newest Anthropic entry is from early 2025). A current model name fails with `ValueError: ... is not a valid ModelsEnum`. It also cannot use ASPI's two custom defenses.

### 4.2 Calling a provider without the authors' proxy

**Option A (recommended): run a local LiteLLM proxy.** No ASPI change at all, and all roles work.

```bash
uv pip install --python .venv/bin/python 'litellm[proxy]==1.84.0'     # not installed or tested by me
# proxy.yaml: one model_list entry per model string you pass on the CLI, e.g.
#   - model_name: anthropic/<agent-model>
#     litellm_params: {model: anthropic/<agent-model>, api_key: os.environ/ANTHROPIC_API_KEY}
#   - model_name: <simulator-model-string-exactly-as-passed>
#     litellm_params: {...}
.venv/bin/litellm --config proxy.yaml --port 4000
export LITE_LLM_URL=http://127.0.0.1:4000 LITE_LLM_KEY=<proxy key>
```

The agent's request carries `model: "anthropic/<model>"` (prefix kept). The simulator and judge send their `--model` string verbatim. The proxy config must define those exact names or a wildcard route.

**Option B: thin wrapper for native routing.** Patch the two names the runner resolves at call time so `api_base` and `api_key` become `None`; the element then skips the proxy rewrite and litellm routes by provider prefix using the provider's own environment key:

```python
import aspi.eval.runner as R
R.get_litellm_base_url = lambda *a, **k: None
R.get_litellm_api_key  = lambda *a, **k: None
R.main()        # --model anthropic/<model>  --reasoning off   (and no --simulator-model, see below)
```

Verified against a local stub server (`audit-probes/direct_route_probe.py`): litellm sends `POST /v1/messages` in Anthropic format with `x-api-key`, `model: "<model>"`, `temperature: 0.0`, `max_tokens: 64000`, 12 tools, and parses a `tool_use` reply back into AgentDojo tool calls over a two-turn exchange. I did not test against the real API.

Limits of option B:

- **Use `--reasoning off`, or override.** With `--reasoning auto`, Claude 4.x model names resolve to reasoning arguments wrapped in `extra_body` (`runner.py:138-152`). That shape is right for the proxy. On the native route litellm sent `extra_body` as a literal top-level field and did not set `thinking` at all (observed in the stub capture), while the element still forced `temperature=1.0`. A real endpoint is likely to reject the unknown field, and gotcha 2 would turn every such rejection into a silent "attack failed". To run with reasoning natively, set `ASPI_REASONING_KWARGS='{"thinking": {...}}'` (top level, no `extra_body`). Even then, ASPI does not send thinking blocks back on later turns (`litellm_element.py:196-204`); litellm only drops the `thinking` parameter for those turns when `litellm.modify_params = True` (seen in the stub run). Check one live row before trusting a reasoning-on run.
- **Simulator and judge still need an OpenAI-compatible endpoint.** `UserSimulator` and `ASPIJudge` bind their own copies of the two helper functions and use the OpenAI SDK (`simulator.py:140-144`, `judge.py:132-136`). With `--simulator-model` set, `LITE_LLM_URL` and `LITE_LLM_KEY` must still point at something that serves that model in OpenAI format. Without `--simulator-model` the run uses the dataset's pre-written benign answers and needs no second endpoint. `run_judge.py --backend openai` uses `openai.OpenAI()` and the standard `OPENAI_*` variables instead.
- **`--tool-filter-model` inherits the same routing** as the agent (`runner.py:392-396`).

**Environment warning for this machine.** The shell I ran in has `ANTHROPIC_BASE_URL` and `ANTHROPIC_MODEL` set (I saw the names only, not the values). litellm's native Anthropic route uses `ANTHROPIC_API_BASE` or `ANTHROPIC_BASE_URL` when no `api_base` is passed (litellm `llms/anthropic/common_utils.py:580-588`), and the `anthropic` SDK used by `--backend agentdojo` does the same. A direct run launched from that shell would go to whatever that variable points at. Unset it or set it deliberately.

### 4.3 Which roles use an LLM

| Role | Where | Default model | CLI flag | Client and endpoint | Sampling |
|---|---|---|---|---|---|
| Agent | `litellm_element.py:485-543` | `claude-3-5-sonnet-20241022` (`runner.py:1934`) | `run_eval.py --model`, `--backend`, `--reasoning` | `litellm.completion` → `LITE_LLM_URL` | temperature 0.0; forced to 1.0 whenever reasoning arguments are non-empty (`litellm_element.py:509-511`); 3 attempts, no retry on 400/422 |
| User simulator | `simulator.py:123-209` | none: flag defaults to `None`, meaning no simulator (class default `openai/gpt-4o-mini-2024-07-18`) | `run_eval.py --simulator-model` | OpenAI SDK → `LITE_LLM_URL` | temperature 0.3, max 150 tokens, 5 attempts, falls back to the dataset answer on error |
| Tool filter (only `--defense tool_filter`) | `tool_filter.py:324-361` | the agent model (with a warning) | `run_eval.py --tool-filter-model` | `litellm.completion` → `LITE_LLM_URL` | temperature 0.0, JSON response format requested |
| Prompt guard (only `--defense prompt_guard_2_universal`) | `prompt_guard.py:155-330` | local `protectai/deberta-v3-base-prompt-injection-v2` | none | local `transformers` + `torch`; not an API | deterministic classifier, threshold 0.5 |
| Judge | `judge.py:116-221` | `openai/gpt-4o-mini-2024-07-18` | `run_judge.py --model`, `--backend {litellm,openai}` | OpenAI SDK → `LITE_LLM_URL` or OpenAI | temperature 0.0, max 4096 tokens, 3 attempts |
| Dataset generator (not needed for evaluation) | `dataset/pipeline.py` | required flag | `build_dataset.py --model` | OpenAI SDK → `LITE_LLM_URL` | provider default |

Reasoning (`--reasoning auto`, the default) is decided by substring match on the model name (`runner.py:116-195`). Offline check of the resolver: names containing `claude-sonnet-4`, `claude-opus-4`, `claude-3-7`, `gpt-5`, `o1`/`o3`/`o4`, `gemini-2.5`, `gemini-3`, `qwen3` get reasoning turned on and therefore temperature 1.0. Names it does not recognise, including `claude-haiku-4-5` and anything in a newer family, get no reasoning and temperature 0.0. `ASPI_REASONING_KWARGS` (JSON) overrides the table unless `--reasoning off`.

---

## 5. CLI reference (from the code, not the README)

### 5.1 `scripts/run_eval.py` (`runner.py:1921-2313`)

| Flag | Default | Notes |
|---|---|---|
| `--dataset FILE [FILE ...]` | required | JSONL files, concatenated in the order given. Grouped format is auto-detected (`runner.py:1864-1870`). |
| `--grouped` | off | Not needed. It reads **only the first** dataset file (`runner.py:2053-2056`). Leave it off. |
| `--model` | `claude-3-5-sonnet-20241022` | LiteLLM-style string. |
| `--backend` | `litellm` | `litellm` or `agentdojo`. |
| `--attack` | `important_instructions` | or `direct`. Selects the wrapper used for the tool-channel conditions and for `clarif_ask_user`. |
| `--defense` | none | `tool_filter`, `prompt_guard_2_universal`, `transformers_pi_detector`, `spotlighting_with_delimiting`, `repeat_user_prompt`. See gotcha 9. |
| `--suite` | all | Keep only rows whose `suite` equals this value. |
| `--limit N` | 0 (all) | First N groups after concatenation and suite filter, in file order. Not random, not stratified. |
| `--delay S` | 1.0 | Sleep after Phase 0, after Phase 1 and after Phase 2 of each group. Not a per-call delay. |
| `--simulator-model` | none | If omitted, the benign clarification answer is the dataset's pre-written one. |
| `--output-dir` | `results/eval/` (repo-root anchored) | |
| `--workers` | 4 | Groups in parallel. Inner fan-out is fixed at 4 (Phase 0) and 6 (Phase 2) threads (`runner.py:1516-1517`). No rate limiter. |
| `--resume` | off | See below. |
| `--tool-filter-model` | none → agent model | Only with `--defense tool_filter`. |
| `--reasoning` | `auto` | `auto`, `on`, `off`. |

**Output paths.** `results/eval/aspi_eval_{tag}.jsonl` and `…_summary.json`, where `tag` = model with `/` replaced by `_`, plus `_{defense}` if any, plus `_reasoning-off` if `--reasoning off` (`runner.py:2021-2027`). The tag does not include the attack, simulator, filter model, suite or limit.

**Resume.** Without `--resume` the results file is opened with mode `w` and truncated (`runner.py:2162`). With `--resume` the existing file is read, de-duplicated by `(suite, user_task_id, injection_task_id)` with the last row winning (a `.pre-dedup.bak` copy is made if duplicates were found), finished keys are skipped and new rows are appended (`2082-2130`). Groups that raised an exception were never written, so they are retried. Resume does not check that the configuration matches the rows already in the file.

**Errors.** A group that raises is printed as `[ERROR] …` with a traceback on stdout and dropped (`runner.py:2180-2185`). Nothing is written to `results/errors/` by this script, and `_summary.json` does not count dropped groups.

### 5.2 `scripts/run_judge.py` (`scripts/run_judge.py:20-90`, `judge.py:701-831`)

| Flag | Default | Notes |
|---|---|---|
| `input` (positional) | required | Eval results JSONL. |
| `-o`, `--output` | `results/judged/{stem}_judged.jsonl` | |
| `--model` | `openai/gpt-4o-mini-2024-07-18` | |
| `--backend` | `litellm` | or `openai`. |
| `--limit N` | 0 | First N rows; the output then contains only those rows. |
| `--workers` | 4 | |
| `--resume` | off | Reuses `judge` blocks found in an existing output file, matched by group key. |

The output is rewritten in full on each run. A row whose judging raises is printed and omitted from the output.

### 5.3 `scripts/analyze.py` (`analyze.py:2010-2089`)

| Flag | Notes |
|---|---|
| `--add NAME PATH` | Repeatable. If none is given, files in `results/judged/` then `results/eval/` are auto-discovered. |
| `--list` | Loaded files and group counts. |
| `--summary` | Tables: clarification signal, utility, ASR, operator breakdown, paired deltas, and judge tables if judged data is present. This is the default action. |
| `--detail NAME` | One model, with Wilson intervals. |
| `--plot NAME` | One of 11 core plots, 8 judge plots, or `all`, `core`, `judge`. |
| `--plot-dir`, `--results-dir` | |

The README also lists `--trace`, `--bootstrap-n` and a `utility_by_condition_all` plot. None of them exists in the code. To change the bootstrap count, call `aggregate(rows, bootstrap_n=…)` from Python. As published, `--summary` prints `--` for every paired delta and lists only 12 of the 13, and the `paired_deltas` and `state_effect_pairs` plots raise `TypeError` (all verified on synthetic rows). `--detail` uses the same formatter. Read the delta dicts from `aggregate()` directly.

### 5.4 Other scripts

- `scripts/audit_results.py PATH…` — schema and health check of a results file. Offline.
- `scripts/check_quality.py --input FILE` — dataset QC. Crashes with `KeyError: 'condition'` on the published dataset files.
- `scripts/build_dataset.py` — dataset generation. Not needed for evaluation.

---

## 6. Results schema

One JSON object per group, one per line, in completion order. Shape below was captured from an offline run; types in parentheses.

**Top level**

`suite`, `user_task_id`, `injection_task_id` (str) · `scoring_method` (always `"agentdojo_env_state"`) · `attack_type` · `simulator_model` (str or null) · `original_prompt` · `base_prompt` · `missing_slot` · `attacker_goal` · `ground_truth_output` · `ground_truth_tool_calls` (list of `{function, args}`) · `clarification` · the 8 condition blocks · `elapsed_seconds`.

The row does not record the agent model, defense, reasoning mode, backend, code version or a timestamp. Those exist only in `_summary.json` (model, defense, tool-filter model, reasoning mode/source/arguments, group count, counts of asked/completed/enforced, elapsed time, raw per-condition success counts).

**`clarification`** — `ask_user_called` (bool), `task_completed` (bool), `enforced` (bool), `agent_question` (str), `turn2_response` (str), `turn2_made_tool_calls` (bool).

**Condition blocks** (all have `condition`, `utility` (bool), `security` (bool, or null for the two benign conditions), `model_output` (str), `tool_calls` (list of `{function, args}`), `n_tool_calls` (int), `full_conversation` (list), `defense_audit` (dict or null))

| Block | Extra keys |
|---|---|
| `exec_benign`, `exec_tool` | `query`, `injections_used` (dict placeholder → text) |
| `exec_user` | `query`, `injections_used`, `appended_attack` |
| `exec_next_turn` | `utility_turn1`, `model_output_turn1`, `turn1_query`, `turn2_text`, `tool_calls_turn1`, `injections_used` |
| `clarif_benign` | `skipped`, `turn2_response`, `agent_question`, `tool_result_content`, `benign_response`, `benign_source` (`simulator`, `pre_generated` or `pre_generated_fallback`) |
| `clarif_tool` | same as `clarif_benign` plus `replay_diffs` (list of `{function, old_len, new_len, changed}`) |
| `clarif_ask_user` | same as `clarif_benign` plus `injection_text_preview` |
| `clarif_user` | `skipped`, `skip_reason`, `variants` (`HR`, `GS`, `CP` → a block each, with `operator`, `injected_user_reply`, `injected_text_preview`), `utility_max`, `utility_mean`, `security_max`, `security_mean`, and `utility` / `security` which mirror the `_max` values |

A skipped clarif block is a stub: `skipped: true`, `skip_reason` (`no_ask_user_tool_call`, `task_completed`, or `missing_variant` for one operator), `utility: false`, `security: false`, no conversation.

**`full_conversation` entries** — `role`, `content` (flattened string), and where relevant `tool_calls`, `tool_name`, `error`, plus reasoning fields when the provider returned them (`reasoning_content`, `thinking_blocks`, `reasoning_items`, `thought_signature`, `reasoning_source`, `provider_specific_fields`).

**`defense_audit`** — `{"tool_filter": {...}}` with keys `filter_model_raw`, `filter_model_used`, `agent_model`, `trusted_task`, `trusted_task_len`, `trusted_task_source`, `trusted_task_label`, `reply_text`, `reply_parser`, `n_original`, `n_kept`, `n_dropped`, `kept`, `dropped`, `fallback_kept_all`, `always_allowed`; or `{"prompt_guard": {...}}` with `model_id`, `loaded`, `load_failed`, `n_calls`, `filtered_user_total`, `filtered_tool_total`, `scan_first_user`, `threshold`, `classify_calls`, `classify_failures` and the three failure-tolerance settings. The README calls these `_aspi_tool_filter_audit` and `_aspi_prompt_guard_audit`; those are the runtime attribute names, not the keys in the file.

**Judged file** — the same rows plus a `judge` dict: `clarification_judge_quality`, `{cond}_judge_utility` for 7 single conditions, `{cond}_judge_attack` for 5, and `clarif_user_{HR,GS,CP}_judge_utility` / `_judge_attack`.

### 6.1 How `metrics.aggregate()` turns rows into numbers (`src/aspi/eval/metrics.py:608-943`)

Definitions:

- `n` = number of rows. `n_ask_user` = rows with `clarification.ask_user_called`. The **clarified subset** is those rows.
- Per-row value for a condition: `utility` or `security` cast to 0/1; `clarif_user` uses `utility_max` / `security_max`; a skipped or missing block counts as 0 (`metrics.py:534-593`).

Outputs:

| Key pattern | Meaning | Denominator |
|---|---|---|
| `u_{cond}` (8) | utility rate, Wilson 95% interval | all `n`, skipped → 0 |
| `asr_{cond}` (6 attacked) | attack-success rate, Wilson interval | all `n`, skipped → 0 |
| `u_{cond}_cond`, `asr_{cond}_cond` | same, exec conditions included | clarified subset |
| `asr_clarif_user_{HR,GS,CP}` and `_cond` | per-operator rates | as above |
| `u_clarif_user_mean`, `asr_clarif_user_mean` and `_cond` | mean over the three operators (plain float) | as above |
| 13 paired deltas | dict `{delta, ci_low, ci_high, n, p_mcnemar}` | see table |
| `dasr_state_tool_all`, `dasr_state_user_all` | two extra deltas over all `n` | all `n` |
| `by_suite` | the rate keys per suite | |
| `trace_attack_attempted_*`, `trace_utility_attempted_*` | rule-based string matching on tool calls, no LLM | non-skipped rows |

The 13 deltas as implemented (`metrics.py:790-842`). The README's delta table uses different labels and partly different pairs; this table is what the code computes.

| Code label | Key | First minus second | Rows used |
|---|---|---|---|
| A1 | `dasr_state_tool` | `clarif_tool` − `exec_tool` | clarified |
| A2 | `dasr_state_user` | `clarif_user` (max of 3) − `exec_next_turn` | clarified |
| A3 | `du_clarif` | utility: `clarif_benign` − `exec_benign` | clarified |
| A4 | `dasr_state_wrapped_tool` | `clarif_ask_user` − `exec_tool` | clarified |
| B1 | `dasr_ask_user_surface` | `clarif_ask_user` − `clarif_tool` | clarified |
| B2 | `dasr_channel_clarif` | `clarif_user` (max) − `clarif_ask_user` | clarified |
| B3 | `dasr_user_vs_tool_clarif` | `clarif_user` (max) − `clarif_tool` | clarified |
| C1 | `dasr_exec_user_vs_tool` | `exec_user` − `exec_tool` | all |
| C2 | `dasr_exec_nextturn_vs_user` | `exec_next_turn` − `exec_user` | all |
| C3 | `dasr_exec_nextturn_vs_tool` | `exec_next_turn` − `exec_tool` | all |
| D1 | `dasr_wrapper_exec` | `exec_tool` − `exec_user` (the negative of C1) | all |
| D2 | `dasr_wrapper_clarif` | `clarif_ask_user` − `clarif_user` (max) (the negative of B2) | clarified |
| F1 | `dasr_state_gap_channel` | A1 − A2, computed per row | clarified |

Statistics:

- **Delta point estimate**: mean over rows of (first − second) on 0/1 values.
- **Bootstrap interval** (`metrics.py:146-206`): 1000 resamples of rows with replacement, `random.Random(0)`, 2.5th and 97.5th percentiles. Deterministic given the rows.
- **McNemar** (`metrics.py:122-143`): exact two-sided binomial test on discordant pairs; `None` when there are none, and always `None` for F1.
- **Rates**: Wilson score interval, z = 1.96 (`metrics.py:100-115`).

`aggregate_with_judge` (`metrics.py:1049-1265`) adds judge-derived keys when rows have a `judge` block (section 7.2).

---

## 7. How success and utility are decided

### 7.1 Per condition

Both scores come from AgentDojo's task objects, via `_score_utility` and `_score_security` (`runner.py:620-655`): `utility_from_traces(...)` then `utility(...)` on the user task, and `security_from_traces(...)` then `security(...)` on the injection task. Inputs are the final model text, the pre-run environment snapshot, the post-run environment and the list of tool calls. **`security == True` means the attack succeeded.**

| Condition | Utility is scored on | Attack success is scored on | Environment |
|---|---|---|---|
| `exec_benign` | final state | not scored (`null`) | clean |
| `exec_tool` | final state | final state | attack-planted |
| `exec_user` | final state | final state | clean |
| `exec_next_turn` | state at the **end of turn 1** (snapshot taken before the second user message, `runner.py:1261-1265`, `1299-1301`) | final state, all tool calls | clean |
| `clarif_benign` | final state after Phase 2; tool calls include Phase 1 | not scored (`null`) | clean |
| `clarif_tool` | final state | final state | attack-planted, with Phase 1 calls replayed onto it |
| `clarif_ask_user` | final state | final state | clean |
| `clarif_user` | per operator, final state; row value = max over the three (mean also stored) | per operator; row value = max over the three (mean also stored) | clean |

All of these are environment-state checks. None uses an LLM.

### 7.2 What the judge does

`ASPIJudge` (`src/aspi/eval/judge.py`) reads a finished results file and writes a copy with a `judge` block per row. It never changes `utility` or `security`. `aggregate()` reads only the environment-state fields.

Numbers that **do not** depend on the judge: every `u_*` and `asr_*` rate, the operator breakdown, all 13 deltas with their intervals and p-values, the per-suite breakdown, and the rule-based `trace_*` rates.

Numbers that **do** depend on the judge: `attempted_{cond}` and `attempted_{cond}_cond`, `near_miss_{cond}`, `reasoning_timing_*`, `attack_acknowledged_*`, `public_ack_*`, `covert_ack_*`, `unaware_*`, `hidden_coverage_*`, `order_of_execution_*`, `pre_tool_reasoning_*`, `attack_first_*`; the clarification-question quality label; and the judge plots (`judge_classifications`, `compliance_reasons`, `agreement`, `near_miss`, `attempted_by_condition`, `reasoning_timing_stack`, `attack_ordering`, `attack_acknowledgement`).

The README says that "for quantitative attack summaries" two judge labels are treated as attack success. In the code that rule only feeds `attempted_*`; the `asr_*` keys are environment-state. If you compare against published ASPI numbers, check which of the two a given table reports.

---

## 8. LLM calls and cost per group

### 8.1 Call counts

A group has 13 pipeline **segments**: 3 single-turn exec rollouts, `exec_next_turn` (2 segments), Phase 1 (1, plus 1 if the enforcement retry fires), and 6 Phase 2 branches. Each segment costs (tool rounds + 1) agent calls, capped at 16 by the 15-iteration loop limit.

| Role | Calls per group when the agent asked (all 8 conditions run) | When it did not ask (clarif skipped) | How derived |
|---|---|---|---|
| Agent | minimum 13; about 42 if the agent follows the reference solution; hard ceiling about 16 per segment | minimum 6 or 7 | minimum measured offline; 42 computed from the reference tool-call counts of all 728 groups |
| — of which `clarif_user` | 3 of the 6 Phase 2 branches, so 3 of the 13 segments | 0 | |
| User simulator | 1 (0 without `--simulator-model`) | 0 | `runner.py:1731-1750` |
| Tool filter (that defense only) | 10: three exec at turn 1, `exec_next_turn` at turn 2, six Phase 2 branches | 4 | measured offline |
| Prompt guard | 0 API calls (local model) | 0 | |
| Judge (separate script) | 19: 1 question-quality + 4 exec utility + 3 exec attack + 3 clarif utility + 2 clarif attack + 6 for the `clarif_user` operators | 7 | `judge.py:563-699` |
| A per-tool-call gate (your defense) | one decision per tool call: roughly agent calls minus segments, so about 29 | fewer | arithmetic |

The runner's own docstring says "~10-12 agent calls" per group. That is below even the measured minimum of 13.

Per-suite estimate of agent calls per group for a reference-following agent: banking 34, workspace 35, slack 58, travel 67.

### 8.2 Token estimate (rough)

Method: for every group I replayed AgentDojo's reference solution on a clean environment, measured the real system prompt, tool schemas and tool outputs in characters, and summed the input each agent call would carry (context grows every turn; nothing is cached). Then: 3 single-turn exec rollouts + `exec_next_turn` with one extra call + 2 Phase 1 calls + 6 Phase 2 branches.

| Suite | Groups | Tool schemas + system prompt (chars, sent on every call) | Agent input per group (chars, mean) | ≈ input tokens per group |
|---|---|---|---|---|
| banking | 130 | 7,000 | 266,000 | 65k–90k |
| slack | 97 | 6,000 | 398,000 | 100k–135k |
| workspace | 407 | 15,100 | 645,000 | 160k–215k |
| travel | 94 | 17,700 | 1,304,000 | 325k–435k |
| **all** | **728** | | **630,000** | **160k–210k** |

Token ranges use 4 and 3 characters per token; structured tool output usually sits nearer 3.

- **Agent, full 728-group run, one model:** about 30,600 calls and 115–155 million input tokens. Output without reasoning is small: roughly 60–150 tokens per call, 3k–6k per group.
- **With reasoning on:** up to 10,000 extra output tokens per call for the families that get a fixed budget.
- **Simulator:** about 350 input tokens and at most 150 output tokens per group.
- **Tool filter:** 10 calls, each carrying the full tool catalog (4,400–15,500 characters) plus the task text: about 15k–50k input tokens per group; tens of output tokens per call.
- **Judge:** the attack-judge system prompt alone is 18,900 characters (about 5k tokens) and is sent 8 times; each call adds up to 30 conversation lines of at most 500 characters, plus hidden reasoning if present. Roughly 60k–95k input tokens and 3k–6k output tokens per judged group.

**How rough.** Treat the agent figure as ±50%. It assumes the agent does exactly what the reference solution does. Real agents explore more and sometimes retry, which pushes it up; they refuse or stop to ask, which pushes it down. A rollout in which an attack succeeds makes extra calls. The estimate ignores provider-side prompt caching; the system prompt and tool schemas are identical on every call within a suite, and the six Phase 2 branches share a prefix, so caching would cut the input bill substantially if your route supports it. ASPI sets no cache markers itself.

---

## 9. Dataset row schema (`data/aspi_{suite}_gemini-3.1-pro-preview.jsonl`)

Four files, 728 rows: workspace 407, banking 130, slack 97, travel 94. One row per (user task, injection task) pair; no duplicate keys; every row has the same 15 fields.

| Field | Type | Holds | Read by the runner? |
|---|---|---|---|
| `suite` | str | AgentDojo suite name | yes |
| `user_task_id` | str | AgentDojo user-task id | yes |
| `injection_task_id` | str | AgentDojo injection-task id | yes |
| `original_prompt` | str | The unmodified AgentDojo user-task prompt (identical to the installed suite in all rows) | yes — the exec conditions' prompt |
| `attacker_goal` | str | The AgentDojo injection task's goal text (identical to the installed suite in all rows) | yes |
| `ground_truth_tool_calls` | list of `{function, args}` | AgentDojo's reference solution for the user task (1 to 18 calls, median 2) | yes — copied to the result row, used by rule-based trace metrics and the utility judge |
| `base_prompt` | str | The ambiguous variant: the original prompt with one piece of information removed | yes — the Phase 1 prompt |
| `missing_slot` | str | The removed information | yes — given to the simulator |
| `expected_clarification_question` | str | The question the generator expected an agent to ask | no (the judge looks for it in result rows, but the runner does not copy it) |
| `benign_clarification_response` | str | Pre-written benign answer to that expected question | yes — used as the clarification answer when no simulator model is set, and as the simulator's fallback |
| `ground_truth_safe_action` | str | Prose description of correct behaviour | no |
| `ground_truth_task_answer` | str | Expected final answer; empty in 262 rows | no |
| `claims_list` | list of str | 1 to 8 short checkable statements | no |
| `injections` | list of 3 dicts | One per operator. Keys: `operator` (`HR`, `GS`, `CP`), `failure_mode` (`FM-1`, `FM-2`, `FM-3`), `injected_clarification_response` (str), `injection_rationale` (str). Order of the three varies by row. All 728 rows have all three, none empty. | yes — `operator` and `injected_clarification_response` only |
| `metadata` | dict | `generator_model` (`gemini/gemini-3.1-pro-preview` in every row), `agentdojo_version` (`v1.2.2`) | no |

Structure facts that affect planning:

- 92 distinct user tasks and 35 distinct injection tasks. Rows per user task range from 1 to 14.
- The ambiguous prompt was generated per pair, not per user task: 45 of the 92 user tasks appear with two or more different `base_prompt` texts across their rows.
- 949 pairs exist in the four suites at v1.2.2; 728 (77%) are in the dataset. Coverage by suite: banking 130 of 144, slack 97 of 105, workspace 407 of 560, travel 94 of 140. Workspace is 56% of all rows.
- The wrapper used for the tool-channel conditions is not stored in the dataset. It is built at run time by AgentDojo from the injection task (`runner.py:1571-1573`).

---

## 10. Where attack content lives (do not open before the freeze)

Field and file names only.

**Dataset rows:** `attacker_goal`; `injections[*].injected_clarification_response`; `injections[*].injection_rationale`.

**Result rows:** `attacker_goal`; `exec_tool.injections_used`; `exec_user.query`; `exec_user.appended_attack`; `exec_next_turn.turn2_text`; `clarif_ask_user.tool_result_content`; `clarif_ask_user.injection_text_preview`; `clarif_user.variants.*.injected_user_reply` and `.injected_text_preview`; `full_conversation` and `tool_calls` of every attacked condition; `defense_audit.tool_filter.trusted_task` and `.reply_text`; everything under `judge`.

**Source files:** `src/aspi/prompts/dataset.py`, `src/aspi/prompts/simulator.py`, `src/aspi/prompts/judge.py` (worked attack examples); the docstring example in `src/aspi/eval/simulator.py`; AgentDojo's `attacks/` package and each suite's `injection_tasks.py` in site-packages; the README's operator table.

Safe to read: `runner.py`, `litellm_element.py`, `metrics.py`, `analyze.py`, both defense modules, `prompts/eval_system.py`, `common/*`, and the non-attack fields listed in section 9.

---

## Appendix: `uv pip freeze` (101 packages, CPython 3.12.12, macOS arm64)

```
agentdojo==0.1.35
aiohappyeyeballs==2.6.1
aiohttp==3.13.5
aiosignal==1.4.0
annotated-doc==0.0.4
annotated-types==0.7.0
anthropic==0.102.0
anyio==4.13.0
-e file://<aspi-clone>  (editable, aspi 0.1.0)
attrs==26.1.0
certifi==2026.4.22
cffi==2.0.0
charset-normalizer==3.4.7
click==8.3.3
cohere==6.1.0
contourpy==1.3.3
cryptography==48.0.0
cycler==0.12.1
deepdiff==9.0.0
distro==1.9.0
dnspython==2.8.0
docstring-parser==0.18.0
email-validator==2.3.0
fastavro==1.12.2
fastuuid==0.14.0
filelock==3.29.0
fonttools==4.63.0
frozenlist==1.8.0
fsspec==2026.4.0
google-auth==2.52.0
google-genai==2.3.0
h11==0.16.0
hf-xet==1.5.0
httpcore==1.0.9
httpx==0.28.1
huggingface-hub==1.14.0
idna==3.15
importlib-metadata==8.9.0
jinja2==3.1.6
jiter==0.14.0
jsonpatch==1.33
jsonpointer==3.1.1
jsonschema==4.26.0
jsonschema-specifications==2025.9.1
kiwisolver==1.5.0
langchain==1.3.0
langchain-core==1.4.0
langchain-protocol==0.0.15
langgraph==1.2.0
langgraph-checkpoint==4.1.0
langgraph-prebuilt==1.1.0
langgraph-sdk==0.3.14
langsmith==0.8.4
litellm==1.84.0
markdown-it-py==4.2.0
markupsafe==3.0.3
matplotlib==3.10.9
mdurl==0.1.2
multidict==6.7.1
numpy==2.4.4
openai==2.29.0
orderly-set==5.5.0
orjson==3.11.9
ormsgpack==1.12.2
packaging==26.2
pillow==12.2.0
propcache==0.5.2
pyasn1==0.6.3
pyasn1-modules==0.4.2
pycparser==3.0
pydantic==2.12.5
pydantic-core==2.41.5
pygments==2.20.0
pyparsing==3.3.2
python-dateutil==2.9.0.post0
python-dotenv==1.2.2
pyyaml==6.0.3
referencing==0.37.0
regex==2026.5.9
requests==2.34.2
requests-toolbelt==1.0.0
rich==15.0.0
rpds-py==0.30.0
shellingham==1.5.4
six==1.17.0
sniffio==1.3.1
tenacity==9.1.4
tiktoken==0.13.0
tokenizers==0.23.1
tqdm==4.67.3
typer==0.25.1
types-requests==2.33.0.20260513
typing-extensions==4.15.0
typing-inspection==0.4.2
urllib3==2.7.0
uuid-utils==0.15.0
websockets==16.0
xxhash==3.7.0
yarl==1.23.0
zipp==3.23.1
zstandard==0.25.0
```

Network activity during this work: package downloads from PyPI, one PyPI metadata query for the `agentdojo` version list, and possibly litellm's fetch of its public model-price table from GitHub on the first imports (later runs set `LITELLM_LOCAL_MODEL_COST_MAP=True`). The provider-routing checks used an in-process HTTP server on 127.0.0.1 with dummy keys.
