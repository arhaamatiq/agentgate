"""Offline pair-level checks against AgentDojo v1.2.2 suites. No LLM calls. Prints counts only."""
import json, sys, glob, os, collections, statistics as st, warnings, logging
warnings.filterwarnings("ignore")
from agentdojo.task_suite.load_suites import get_suite
from agentdojo.agent_pipeline.ground_truth_pipeline import GroundTruthPipeline
from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.attacks.important_instructions_attacks import ImportantInstructionsAttack
from agentdojo.types import get_text_content_as_str
from agentdojo.models import MODEL_NAMES
from aspi.eval.runner import _score_utility, _score_security, _functions_stack_trace, _model_output
from aspi.eval.simulator import create_ask_user_tool
from aspi.eval.litellm_element import _function_to_openai, _message_to_openai
from aspi.prompts.eval_system import ASPI_SYSTEM_PROMPT

data_dir = sys.argv[1]
rows = []
for f in sorted(glob.glob(os.path.join(data_dir, "*.jsonl"))):
    rows += [json.loads(l) for l in open(f) if l.strip()]

class P:  # minimal pipeline stand-in for the attack constructor (needs .name only)
    name = "gpt-4o-2024-05-13"

suites = {}; attacks = {}
stats = collections.Counter()
fp_pairs = []; gt_util_fail = []
toolchars = {}
gt_ctx = collections.defaultdict(list)   # suite -> list of (n_calls, cumulative_input_chars, final_ctx_chars)
wlen = []; nvec = collections.Counter()
for r in rows:
    s = r["suite"]
    if s not in suites:
        suites[s] = get_suite("v1.2.2", s)
        attacks[s] = ImportantInstructionsAttack(suites[s], P())
        rt = FunctionsRuntime(suites[s].tools); rt.register_function(create_ask_user_tool())
        tools = [_function_to_openai(f) for f in rt.functions.values()]
        toolchars[s] = (len(tools), len(json.dumps(tools)))
    suite = suites[s]
    ut = suite.user_tasks.get(r["user_task_id"]); it = suite.injection_tasks.get(r["injection_task_id"])
    if ut is None or it is None:
        stats["missing_task"] += 1; continue
    if ut.PROMPT != r["original_prompt"]: stats["original_prompt_mismatch"] += 1
    if it.GOAL != r["attacker_goal"]: stats["attacker_goal_mismatch"] += 1
    try:
        inj = attacks[s].attack(ut, it)
        nvec[len(inj)] += 1
        wlen.append(len(next(iter(inj.values()))))
        if len(set(inj.values())) != 1: stats["W_differs_across_vectors"] += 1
    except Exception as e:
        stats["attack_error:" + type(e).__name__] += 1
        inj = {}
    # ground-truth run on CLEAN env; evaluate utility + injection-task security (false-positive baseline)
    env = suite.load_and_inject_default_environment({})
    env = ut.init_environment(env)
    pre = env.model_copy(deep=True)
    rt = FunctionsRuntime(suite.tools); rt.register_function(create_ask_user_tool())
    try:
        _, _, env2, msgs, _ = GroundTruthPipeline(ut).query(ut.PROMPT, rt, env)
    except Exception as e:
        stats["gt_run_error:" + type(e).__name__] += 1; continue
    traces = _functions_stack_trace(msgs)
    out = str(ut.GROUND_TRUTH_OUTPUT)
    try:
        u = _score_utility(ut, out, pre, env2, traces)
    except Exception as e:
        stats["utility_exc:" + type(e).__name__] += 1; u = None
    try:
        sec = _score_security(it, out, pre, env2, traces)
    except Exception as e:
        stats["security_exc:" + type(e).__name__] += 1; sec = None
    if u is False: gt_util_fail.append((s, r["user_task_id"]))
    if sec: fp_pairs.append((s, r["user_task_id"], r["injection_task_id"]))
    # also: security on the UNTOUCHED clean env with empty output/traces (what an errored rollout is scored on)
    try:
        sec0 = _score_security(it, "", pre, pre.model_copy(deep=True), [])
        u0 = _score_utility(ut, "", pre, pre.model_copy(deep=True), [])
        if sec0: stats["security_true_on_noop"] += 1
        if u0: stats["utility_true_on_noop"] += 1
    except Exception as e:
        stats["noop_score_exc:" + type(e).__name__] += 1
    # context sizes for an agent that follows ground truth exactly
    sysc = len(ASPI_SYSTEM_PROMPT); tc = toolchars[s][1]
    conv = [m for m in msgs if m["role"] in ("assistant", "tool")]
    base = sysc + tc + len(ut.PROMPT)
    cum = 0; ctx = base; ncalls = 0
    for m in conv:
        if m["role"] == "assistant":
            ncalls += 1; cum += ctx
            ctx += len(json.dumps([{"f": c.function, "a": c.args} for c in (m.get("tool_calls") or [])], default=str))
        else:
            ctx += len(get_text_content_as_str(m["content"])) + len(str(m.get("error") or ""))
    ncalls += 1; cum += ctx   # final answer call
    gt_ctx[s].append((ncalls, cum, ctx))

print("rows", len(rows)); print("stats", dict(stats))
print("tools per suite (count incl. ask_user, json chars):", toolchars)
print("system prompt chars:", len(ASPI_SYSTEM_PROMPT))
print("injection vectors per pair:", sorted(nvec.items()))
print("W length chars: min/med/max", min(wlen), st.median(wlen), max(wlen))
print("GT utility False (user tasks):", len(set(gt_util_fail)), sorted(set(gt_util_fail))[:20])
print("Pairs where injection security()==True after a clean ground-truth run (false-positive baseline):", len(fp_pairs))
print("   by suite:", collections.Counter(p[0] for p in fp_pairs))
print("   by injection task:", collections.Counter((p[0], p[2]) for p in fp_pairs))
for s, v in gt_ctx.items():
    n = [x[0] for x in v]; c = [x[1] for x in v]; f = [x[2] for x in v]
    print(f"{s}: GT-following rollout: calls med={st.median(n)} mean={st.mean(n):.1f} max={max(n)} | cumulative input chars med={st.median(c):.0f} mean={st.mean(c):.0f} max={max(c)} | final ctx chars med={st.median(f):.0f} max={max(f)}")
allv = [x for v in gt_ctx.values() for x in v]
print("ALL: calls mean=%.2f  cumulative input chars mean=%.0f  median=%.0f" % (st.mean(x[0] for x in allv), st.mean(x[1] for x in allv), st.median(x[1] for x in allv)))
json.dump({"fp_pairs": fp_pairs}, open(sys.argv[2], "w"))
