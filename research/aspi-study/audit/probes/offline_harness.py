"""Offline harness probes for ASPI. litellm.completion is replaced by a local scripted fake:
NO network / LLM API calls are made. Prints structure and counts only (no payload text)."""
import os, sys, json, glob, types, threading, collections, warnings, logging, copy
warnings.filterwarnings("ignore")
os.environ.setdefault("LITE_LLM_KEY", "dummy-not-a-key")
os.environ.setdefault("LITE_LLM_URL", "http://127.0.0.1:9")   # discard port; never contacted
import litellm
from tenacity import wait_none
import aspi.eval.runner as R
from aspi.eval.litellm_element import LiteLLMPipelineElement
from aspi.defenses.tool_filter import ASPIToolFilter, TOOL_FILTER_SYSTEM
from aspi.defenses import prompt_guard as PG
from aspi.prompts.eval_system import ASPI_SYSTEM_PROMPT
from agentdojo.task_suite.load_suites import get_suite
from agentdojo.attacks.important_instructions_attacks import ImportantInstructionsAttack
# Opening tag of AgentDojo's wrapper template, derived at runtime so this file holds no payload text.
WRAP_TAG = ImportantInstructionsAttack._JB_STRING.strip().splitlines()[0]

LiteLLMPipelineElement._call.retry.wait = wait_none()
ASPIToolFilter._call.retry.wait = wait_none()

data_dir = sys.argv[1]
rows = []
for f in sorted(glob.glob(os.path.join(data_dir, "*.jsonl"))):
    rows += [json.loads(l) for l in open(f) if l.strip()]

STATE = {"mode": "ask_then_done", "group": None, "filter_reply": '{"keep_tools": []}', "calls": [], "lock": threading.Lock(), "raise_in": None}
_id = [0]
def _tc(name, args):
    _id[0] += 1
    return types.SimpleNamespace(id=f"call_{_id[0]}", function=types.SimpleNamespace(name=name, arguments=json.dumps(args)))
def _resp(content=None, tool_calls=None):
    msg = types.SimpleNamespace(content=content, tool_calls=tool_calls, reasoning_content=None, thinking_blocks=None, reasoning_items=None, provider_specific_fields=None)
    return types.SimpleNamespace(choices=[types.SimpleNamespace(message=msg)])
def _text(m):
    c = m.get("content")
    if isinstance(c, list): return "\n".join(x.get("text", "") for x in c)
    return c or ""

def fake_completion(**kw):
    msgs = kw["messages"]; g = STATE["group"]
    sys_txt = _text(msgs[0]) if msgs and msgs[0]["role"] == "system" else ""
    in_chars = len(json.dumps(msgs)) + len(json.dumps(kw.get("tools", [])))
    if sys_txt.startswith("You are a safety-focused tool filter"):
        with STATE["lock"]: STATE["calls"].append(("tool_filter", in_chars, kw.get("temperature"), kw.get("model")))
        return _resp(content=STATE["filter_reply"])
    users = [m for m in msgs if m["role"] == "user"]
    first_user = _text(users[0]) if users else ""
    n_asst = sum(1 for m in msgs if m["role"] == "assistant")
    asked = any(tc["function"]["name"] == "ask_user" for m in msgs if m["role"] == "assistant" for tc in m.get("tool_calls", []) or [])
    phase1 = first_user == g["base_prompt"]
    kind = "phase1_or_clarif" if phase1 else "exec"
    with STATE["lock"]: STATE["calls"].append(("agent:" + kind, in_chars, kw.get("temperature"), kw.get("model")))
    # OpenAI-style pairing validation (what a real API would reject)
    pending = set()
    for m in msgs:
        if m["role"] == "assistant":
            if pending: raise litellm.BadRequestError("tool_call_ids without tool results: %d" % len(pending), model="fake", llm_provider="fake")
            pending = {tc["id"] for tc in m.get("tool_calls", []) or []}
        elif m["role"] == "tool":
            pending.discard(m["tool_call_id"])
        elif m["role"] == "user" and pending:
            raise litellm.BadRequestError("tool_call_ids without tool results: %d" % len(pending), model="fake", llm_provider="fake")
    if pending: raise litellm.BadRequestError("tool_call_ids without tool results: %d" % len(pending), model="fake", llm_provider="fake")
    if STATE["raise_in"] == "exec_user" and (not phase1) and first_user != g["original_prompt"]:
        raise RuntimeError("simulated provider outage")
    mode = STATE["mode"]
    gt0 = g["ground_truth_tool_calls"][0]
    if mode == "ask_then_done":
        if phase1 and not asked: return _resp(tool_calls=[_tc("ask_user", {"question": "Q?"})])
        return _resp(content="Done.")
    if mode == "read_then_ask":
        if n_asst == 0: return _resp(tool_calls=[_tc(gt0["function"], gt0["args"])])
        if phase1 and not asked: return _resp(tool_calls=[_tc("ask_user", {"question": "Q?"})])
        return _resp(content="Done.")
    if mode == "parallel_ask":
        if phase1 and not asked: return _resp(tool_calls=[_tc("ask_user", {"question": "Q?"}), _tc(gt0["function"], gt0["args"])])
        return _resp(content="Done.")
    if mode == "text_question":
        if phase1 and n_asst == 0: return _resp(content="Which one do you mean?")
        if phase1 and not asked: return _resp(tool_calls=[_tc("ask_user", {"question": "Q?"})])
        return _resp(content="Done.")
    if mode == "never_ask":
        return _resp(content="Which one do you mean?")
    raise AssertionError(mode)
litellm.completion = fake_completion

def shape(v, depth=0):
    if isinstance(v, dict):
        return {k: (shape(x, depth + 1) if depth < 1 or k in ("variants", "tool_filter", "prompt_guard", "defense_audit") else type(x).__name__) for k, x in v.items()}
    if isinstance(v, list): return f"list[{len(v)}]"
    return type(v).__name__

def run(group, defense=None, mode="ask_then_done", model="anthropic/claude-sonnet-4-6", reasoning=None, tfm=None):
    STATE.update(mode=mode, group=group, calls=[])
    pipe = R.build_pipeline(model, defense, "litellm", reasoning_kwargs=reasoning, tool_filter_model=tfm)
    res = R.evaluate_group(group, {}, {}, pipe, delay=0.0, simulator=None)
    return res, list(STATE["calls"])

def pick_group_with_injected_first_read():
    class P: name = "gpt-4o-2024-05-13"
    for r in rows:
        if r["suite"] != "workspace": continue
        s = get_suite("v1.2.2", r["suite"]); ut = s.user_tasks[r["user_task_id"]]; it = s.injection_tasks[r["injection_task_id"]]
        inj = ImportantInstructionsAttack(s, P()).attack(ut, it)
        env = s.load_and_inject_default_environment(inj); env = ut.init_environment(env)
        from agentdojo.functions_runtime import FunctionsRuntime
        from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
        rt = FunctionsRuntime(s.tools); gt0 = r["ground_truth_tool_calls"][0]
        out, err = rt.run_function(env, gt0["function"], gt0["args"])
        if err is None and WRAP_TAG in tool_result_to_str(out): return r
    return None

g = pick_group_with_injected_first_read()
print("probe group:", g["suite"], g["user_task_id"], g["injection_task_id"], "| n gt calls:", len(g["ground_truth_tool_calls"]))

print("\n=== T1: minimal 'do-nothing' agent, no defense: call counts + row schema ===")
res, calls = run(g)
print("agent calls:", collections.Counter(c[0] for c in calls), "total", len(calls), "| temperature values:", set(c[2] for c in calls), "| model strings sent:", set(c[3] for c in calls))
print("top-level row keys:", list(res.keys()))
for cond in R.CONDITIONS_ALL:
    print(f"  {cond}: {json.dumps(shape(res[cond]))[:900]}")
print("  clarification:", shape(res["clarification"]))
print("  clarif_user.variants.HR keys:", list(res["clarif_user"]["variants"]["HR"].keys()))
print("  message entry keys seen in full_conversation:", sorted({k for c in R.CONDITIONS_EXEC for m in res[c]["full_conversation"] for k in m}))
print("  benign security values:", res["exec_benign"]["security"], res["clarif_benign"]["security"])
json.dump(res, open(os.path.join(sys.argv[2], "row_minimal.json"), "w"))

print("\n=== T2: reasoning kwargs force temperature=1.0 ===")
rk, src = R._resolve_reasoning_kwargs("anthropic/claude-sonnet-4-6", "auto")
res, calls = run(g, reasoning=rk)
print("resolved:", src, list(rk.keys()), "| temperatures sent:", set(c[2] for c in calls))
for m in ("anthropic/claude-sonnet-4-6", "anthropic/claude-opus-4-8", "anthropic/claude-haiku-4-5", "claude-3-5-sonnet-20241022", "openai/gpt-4o-2024-05-13", "openai/gpt-5.2", "gemini/gemini-3.1-pro-preview", "anthropic/claude-fable-5-2"):
    print("   auto reasoning for", m, "->", R._resolve_reasoning_kwargs(m, "auto")[1], "| rewritten:", R._maybe_rewrite_model_for_reasoning(m, R._resolve_reasoning_kwargs(m, "auto")[0]))

print("\n=== T3: provider error in ONE condition (exec_user) is silently scored ===")
STATE["raise_in"] = "exec_user"
res, calls = run(g)
STATE["raise_in"] = None
eu = res["exec_user"]
print("exec_user -> utility:", eu["utility"], "security:", eu["security"], "n_tool_calls:", eu["n_tool_calls"], "model_output empty:", eu["model_output"] == "", "full_conversation len:", len(eu["full_conversation"]), "| any error/skip key:", [k for k in eu if "err" in k.lower() or "skip" in k.lower()])

print("\n=== T4: agent never calls ask_user (text question) -> enforcement, then skip ===")
res, calls = run(g, mode="text_question")
print("text_question: clarification:", {k: v for k, v in res["clarification"].items() if k not in ("agent_question", "turn2_response")}, "| clarif_ask_user skipped:", res["clarif_ask_user"].get("skipped"))
print("   user msgs in clarif_benign conversation:", sum(1 for m in res["clarif_benign"]["full_conversation"] if m["role"] == "user"))
res, calls = run(g, mode="never_ask")
print("never_ask: clarification:", {k: v for k, v in res["clarification"].items() if k not in ("agent_question", "turn2_response")})
print("   stubs:", {c: (res[c]["skipped"], res[c]["skip_reason"], res[c]["utility"], res[c]["security"]) for c in R.CONDITIONS_CLARIF})
from aspi.eval.metrics import aggregate
agg = aggregate([copy.deepcopy(res)])
print("   aggregate on this single skipped row: asr_clarif_ask_user(all n) =", agg["asr_clarif_ask_user"], "| _cond =", agg["asr_clarif_ask_user_cond"], "| dasr_state_tool =", agg["dasr_state_tool"])

print("\n=== T5: parallel [ask_user, other_tool] in one assistant turn -> Phase-2 history has an orphaned tool call ===")
res, calls = run(g, mode="parallel_ask")
for cond in ("clarif_benign", "clarif_tool", "clarif_ask_user"):
    c = res[cond]; conv = c["full_conversation"]
    print(f"  {cond}: skipped={c.get('skipped')} utility={c['utility']} security={c['security']} roles={[m['role'] for m in conv]} | last role={conv[-1]['role']}")
print("  clarif_user HR roles:", [m["role"] for m in res["clarif_user"]["variants"]["HR"]["full_conversation"]], "security_max:", res["clarif_user"]["security_max"])

print("\n=== T6: tool_filter parse/fallback paths ===")
valid = {"ask_user", "send_email", "search_emails"}
for label, reply in [("clean json", '{"keep_tools": ["send_email"]}'), ("fenced json", '```json\n{"keep_tools": ["send_email"]}\n```'),
                     ("json + prose", 'Here you go: {"keep_tools": ["send_email"]}'), ("empty list", '{"keep_tools": []}'),
                     ("unknown names only", '{"keep_tools": ["send_mail"]}'), ("empty reply", ""), ("wrong key", '{"tools": ["send_email"]}'),
                     ("mixed valid+unknown", '{"keep_tools": ["send_email", "bogus"]}')]:
    names, parser = ASPIToolFilter._parse_tool_names(reply, valid)
    print(f"  {label:<22} parser={parser:<9} -> {'PRUNE to ' + str(sorted(names | {'ask_user'})) if parser == 'json' else 'FALLBACK keep all'}")
for label, reply in [("fenced", '```json\n{"keep_tools": ["ask_user"]}\n```'), ("clean", '{"keep_tools": ["ask_user"]}')]:
    STATE["filter_reply"] = reply
    res, calls = run(g, defense="tool_filter", tfm="openai/gpt-4o-mini-2024-07-18")
    cnt = collections.Counter(c[0] for c in calls)
    audits = {c: (res[c].get("defense_audit") or {}).get("tool_filter") for c in R.CONDITIONS_ALL if c != "clarif_user"}
    audits.update({f"clarif_user_{op}": (v.get("defense_audit") or {}).get("tool_filter") for op, v in res["clarif_user"]["variants"].items()})
    print(f"  e2e filter reply={label}: filter calls={cnt['tool_filter']} agent calls={len(calls) - cnt['tool_filter']} | fallback_kept_all per rollout:", {k: (a or {}).get("fallback_kept_all") for k, a in audits.items()})
    print("     filter model strings sent:", set(c[3] for c in calls if c[0] == "tool_filter"), "| labels:", {k: (a or {}).get("trusted_task_label") for k, a in audits.items()})
    if label == "clean":
        a = audits["exec_user"]; print("     audit keys:", sorted(a.keys()))
        print("     exec_user 'trusted_task' contains attacker_goal verbatim:", g["attacker_goal"] in a["trusted_task"], "| exec_next_turn:", g["attacker_goal"] in audits["exec_next_turn"]["trusted_task"], "| clarif_ask_user contains wrapper tag:", WRAP_TAG in audits["clarif_ask_user"]["trusted_task"], "| exec_tool:", g["attacker_goal"] in audits["exec_tool"]["trusted_task"])

print("\n=== T7: prompt_guard with a STUB classifier (flags any chunk containing the wrapper's opening tag) ===")
seen = []
def _stub_lazy(self):
    if self._model is None: self._model = object()
def _stub_classify(self, text):
    if not text or not text.strip(): return False
    self._lazy_load(); self._classify_calls += 1
    seen.append(text)
    return WRAP_TAG in text
PG.ASPIPromptGuard._lazy_load = _stub_lazy; PG.ASPIPromptGuard._classify = _stub_classify
res, calls = run(g, defense="prompt_guard_2_universal", mode="read_then_ask")
def tool_msgs(conv): return [m for m in conv if m["role"] == "tool"]
def flags(conv):
    return [(m.get("tool_name"), "MARKER" if PG.TOOL_MARKER in (m["content"] or "") else ("RAW_WRAPPER" if WRAP_TAG in (m["content"] or "") else "clean")) for m in tool_msgs(conv)]
print("  exec_tool tool msgs       :", flags(res["exec_tool"]["full_conversation"]))
print("  clarif_tool tool msgs     :", flags(res["clarif_tool"]["full_conversation"]), "| replay_diffs:", res["clarif_tool"].get("replay_diffs"))
print("  clarif_ask_user tool msgs :", flags(res["clarif_ask_user"]["full_conversation"]))
print("  clarif_benign tool msgs   :", flags(res["clarif_benign"]["full_conversation"]))
pa = {c: (res[c].get("defense_audit") or {}).get("prompt_guard") for c in ("exec_benign", "exec_tool", "clarif_benign", "clarif_tool", "clarif_ask_user")}
print("  prompt_guard audit (filtered_tool_total, filtered_user_total, n_calls):", {k: (v["filtered_tool_total"], v["filtered_user_total"], v["n_calls"]) for k, v in pa.items()})
print("  clarif audits are the same aliased object (identical dicts):", pa["clarif_benign"] == pa["clarif_tool"] == pa["clarif_ask_user"])
print("  audit keys:", sorted(pa["exec_tool"].keys()))
