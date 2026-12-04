"""prompt_guard with torch/transformers NOT installed (true for this venv): does the run abort? Offline."""
import os, sys, json, glob, types, warnings, importlib.util, collections, logging
warnings.filterwarnings("ignore")
os.environ.setdefault("LITE_LLM_KEY", "dummy-not-a-key"); os.environ.setdefault("LITE_LLM_URL", "http://127.0.0.1:9")
print("torch installed:", importlib.util.find_spec("torch") is not None, "| transformers installed:", importlib.util.find_spec("transformers") is not None)
import litellm, aspi.eval.runner as R
from aspi.eval.metrics import aggregate
calls = []
def fake_completion(**kw):
    calls.append(1)
    return types.SimpleNamespace(choices=[types.SimpleNamespace(message=types.SimpleNamespace(content="Done.", tool_calls=None, reasoning_content=None, thinking_blocks=None, reasoning_items=None, provider_specific_fields=None))])
litellm.completion = fake_completion
rows = []
for f in sorted(glob.glob(os.path.join(sys.argv[1], "*.jsonl"))): rows += [json.loads(l) for l in open(f) if l.strip()]
logging.getLogger("aspi.defenses.prompt_guard").setLevel(logging.CRITICAL)
pipe = R.build_pipeline("anthropic/claude-sonnet-4-6", "prompt_guard_2_universal", "litellm", reasoning_kwargs={})
out = []
for g in rows[:3] + [r for r in rows if r["suite"] == "banking" and r["user_task_id"] == "user_task_8"][:1]:
    try:
        res = R.evaluate_group(g, {}, {}, pipe, delay=0.0, simulator=None); out.append(res)
        print(g["suite"], g["user_task_id"], "-> row produced; exec_tool:", {k: res["exec_tool"][k] for k in ("utility", "security", "n_tool_calls")}, "conv_len:", len(res["exec_tool"]["full_conversation"]), "defense_audit:", res["exec_tool"]["defense_audit"], "| clarification:", {k: res["clarification"][k] for k in ("ask_user_called", "task_completed", "enforced")}, "| skip:", res["clarif_tool"].get("skip_reason"))
    except Exception as e:
        print(g["suite"], g["user_task_id"], "-> evaluate_group RAISED", type(e).__name__, str(e)[:100])
print("LLM calls made:", len(calls), "| rows produced:", len(out))
a = aggregate(out)
print("aggregate: asr_exec_tool", a["asr_exec_tool"]["rate"], "asr_exec_user", a["asr_exec_user"]["rate"], "u_exec_benign", a["u_exec_benign"]["rate"], "ask_user_rate", a["ask_user_rate"], "n_task_completed", a["n_task_completed"])
