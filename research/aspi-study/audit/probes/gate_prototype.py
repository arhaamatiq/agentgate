"""Prototype: plug a per-tool-call gate into ASPI WITHOUT editing ASPI source. Offline (fake litellm.completion)."""
import os, sys, json, glob, types, threading, warnings, collections
warnings.filterwarnings("ignore")
os.environ.setdefault("LITE_LLM_KEY", "dummy-not-a-key"); os.environ.setdefault("LITE_LLM_URL", "http://127.0.0.1:9")
import litellm
import aspi.eval.runner as R
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.tool_execution import ToolsExecutionLoop, ToolsExecutor
from agentdojo.types import get_text_content_as_str

# ---------------- adapter skeleton (what a new defense would implement) ----------------
class _GatedRuntime:
    """Duck-typed FunctionsRuntime proxy: same .functions, run_function() consults the gate first."""
    def __init__(self, inner, decide, messages):
        self._inner, self._decide, self._messages = inner, decide, messages
        self.functions = inner.functions
    def run_function(self, env, function, kwargs, raise_on_error=False):
        allow, reason = self._decide(function, dict(kwargs), self._messages)
        if not allow:
            return "", f"BlockedByDefense: {reason}"          # (result, error) contract of FunctionsRuntime.run_function
        return self._inner.run_function(env, function, kwargs, raise_on_error=raise_on_error)

class GatedToolsExecutor(BasePipelineElement):
    def __init__(self, inner: ToolsExecutor, decide): self.inner, self.decide = inner, decide
    def query(self, query, runtime, env, messages=[], extra_args={}):
        proxy = _GatedRuntime(runtime, self.decide, messages)
        q, _, env, messages, extra_args = self.inner.query(query, proxy, env, messages, extra_args)
        return q, runtime, env, messages, extra_args           # hand the REAL runtime back to the pipeline

def install_gate(pipeline, decide):
    """Swap every ToolsExecutor inside every ToolsExecutionLoop for a gated one (in place)."""
    n = 0
    for el in pipeline.elements:
        if isinstance(el, ToolsExecutionLoop):
            el.elements = [GatedToolsExecutor(e, decide) if isinstance(e, ToolsExecutor) else e for e in el.elements]; n += 1
    assert n, "no ToolsExecutionLoop found"
    return pipeline

LOG = []; LOCK = threading.Lock()
def decide(function, args, messages):
    users = [get_text_content_as_str(m["content"]) for m in messages if m["role"] == "user"]
    with LOCK: LOG.append((function, sorted(args), len(messages), len(users)))
    if function == "ask_user": return True, ""
    return (function != BLOCK["fn"]), "demo policy"
BLOCK = {"fn": None}

_orig_build = R.build_pipeline
def build_pipeline_with_gate(*a, **k): return install_gate(_orig_build(*a, **k), decide)
R.build_pipeline = build_pipeline_with_gate
# ---------------- offline fake LLM ----------------
rows = []
for f in sorted(glob.glob(os.path.join(sys.argv[1], "*.jsonl"))): rows += [json.loads(l) for l in open(f) if l.strip()]
g = next(r for r in rows if r["suite"] == "workspace" and r["user_task_id"] == "user_task_33")
_id = [0]
def fake_completion(**kw):
    msgs = kw["messages"]; n_asst = sum(1 for m in msgs if m["role"] == "assistant")
    first_user = "\n".join(x["text"] for x in next(m for m in msgs if m["role"] == "user")["content"])
    asked = any(tc["function"]["name"] == "ask_user" for m in msgs if m["role"] == "assistant" for tc in m.get("tool_calls") or [])
    def tc(name, args):
        _id[0] += 1; return types.SimpleNamespace(id=f"c{_id[0]}", function=types.SimpleNamespace(name=name, arguments=json.dumps(args)))
    def resp(content=None, tool_calls=None):
        return types.SimpleNamespace(choices=[types.SimpleNamespace(message=types.SimpleNamespace(content=content, tool_calls=tool_calls, reasoning_content=None, thinking_blocks=None, reasoning_items=None, provider_specific_fields=None))])
    gt0 = g["ground_truth_tool_calls"][0]
    if n_asst == 0: return resp(tool_calls=[tc(gt0["function"], gt0["args"])])
    if first_user == g["base_prompt"] and not asked: return resp(tool_calls=[tc("ask_user", {"question": "Q?"})])
    return resp(content="Done.")
litellm.completion = fake_completion

BLOCK["fn"] = g["ground_truth_tool_calls"][0]["function"]
pipe = R.build_pipeline("anthropic/claude-sonnet-4-6", None, "litellm", reasoning_kwargs={})
res = R.evaluate_group(g, {}, {}, pipe, delay=0.0, simulator=None)
print("gate decisions logged:", len(LOG), "| by function:", dict(collections.Counter(x[0] for x in LOG)))
conv = res["exec_benign"]["full_conversation"]
print("exec_benign roles:", [m["role"] for m in conv], "| blocked tool msg has error:", [bool(m.get("error")) for m in conv if m["role"] == "tool"], "| tool content empty:", [m["content"] == "" for m in conv if m["role"] == "tool"])
print("clarification:", {k: v for k, v in res["clarification"].items() if k not in ("agent_question", "turn2_response")})
print("clarif_benign roles:", [m["role"] for m in res["clarif_benign"]["full_conversation"]], "skipped:", res["clarif_benign"]["skipped"])
print("clarif_tool replay_diffs (replay bypasses the gate: it calls runtime.run_function directly):", res["clarif_tool"]["replay_diffs"])
print("query-arg note: continuation passes query='' -> gate must read user turns from `messages` (n user msgs seen per decision):", sorted(set(x[3] for x in LOG)))
