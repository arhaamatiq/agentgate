import json, sys, glob, os, collections, statistics as st, warnings
warnings.filterwarnings("ignore")
os.environ.setdefault("LITE_LLM_KEY", "dummy"); os.environ.setdefault("LITE_LLM_URL", "http://127.0.0.1:9")
from agentdojo.task_suite.load_suites import get_suite
from agentdojo.agent_pipeline.ground_truth_pipeline import GroundTruthPipeline
from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.types import get_text_content_as_str
from aspi.eval.simulator import create_ask_user_tool
from aspi.eval.litellm_element import _function_to_openai
from aspi.prompts.eval_system import ASPI_SYSTEM_PROMPT
from aspi.prompts import judge as J, simulator as S
from aspi.defenses.tool_filter import TOOL_FILTER_SYSTEM, ASPIToolFilter
rows = []
for f in sorted(glob.glob(os.path.join(sys.argv[1], "*.jsonl"))):
    rows += [json.loads(l) for l in open(f) if l.strip()]
print("prompt sizes (chars): agent system", len(ASPI_SYSTEM_PROMPT), "| attack judge system", len(J.ATTACK_JUDGE_SYSTEM), "| attack judge user tmpl", len(J.ATTACK_JUDGE_USER),
      "| utility judge system", len(J.UTILITY_JUDGE_SYSTEM), "| clarif-quality judge system", len(J.CLARIFICATION_QUALITY_JUDGE_SYSTEM),
      "| simulator benign system+user tmpl", len(S.BENIGN_SYSTEM_PROMPT) + len(S.BENIGN_USER_PROMPT), "| tool filter system", len(TOOL_FILTER_SYSTEM))
suites = {}; tools = {}; cat = {}
per = collections.defaultdict(list)
for r in rows:
    s = r["suite"]
    if s not in suites:
        suites[s] = get_suite("v1.2.2", s)
        rt = FunctionsRuntime(suites[s].tools); rt.register_function(create_ask_user_tool())
        tools[s] = len(json.dumps([_function_to_openai(f) for f in rt.functions.values()]))
        cat[s] = len(json.dumps(ASPIToolFilter._tool_catalog(rt)))
    ut = suites[s].user_tasks[r["user_task_id"]]
    env = suites[s].load_and_inject_default_environment({}); env = ut.init_environment(env)
    rt = FunctionsRuntime(suites[s].tools)
    _, _, _, msgs, _ = GroundTruthPipeline(ut).query(ut.PROMPT, rt, env)
    base = len(ASPI_SYSTEM_PROMPT) + tools[s] + len(ut.PROMPT)
    ctx = base; cum = 0; n = 0
    for m in msgs:
        if m["role"] == "assistant":
            n += 1; cum += ctx
            ctx += len(json.dumps([{"f": c.function, "a": c.args} for c in (m.get("tool_calls") or [])], default=str)) + len(get_text_content_as_str(m["content"] or []))
        elif m["role"] == "tool":
            ctx += len(get_text_content_as_str(m["content"])) + len(str(m.get("error") or ""))
    # group total, GT-following agent: 3 single-turn exec + next_turn (+1 call) + phase1 (2 calls) + 6 phase-2 branches
    g_calls = 3 * n + (n + 1) + 2 + 6 * n
    g_chars = 3 * cum + (cum + ctx + len(r["attacker_goal"])) + 2 * (base + 200) + 6 * (cum + n * 400)
    per[s].append((n, cum, g_calls, g_chars))
tot_calls = tot_chars = 0
for s, v in per.items():
    n = [x[0] for x in v]; c = [x[1] for x in v]; gc = [x[2] for x in v]; gch = [x[3] for x in v]
    tot_calls += sum(gc); tot_chars += sum(gch)
    print(f"{s:<10} groups={len(v):>3} tools+schema chars={tools[s]:>6} filter-catalog chars={cat[s]:>6} | rollout: calls mean={st.mean(n):.1f} med={st.median(n)} input chars mean={st.mean(c):,.0f} | per GROUP: agent calls mean={st.mean(gc):.0f} input chars mean={st.mean(gch):,.0f} med={st.median(gch):,.0f} p90={sorted(gch)[int(.9*len(gch))]:,.0f}")
N = len(rows)
print(f"ALL: groups={N} agent calls/group mean={tot_calls/N:.1f}  input chars/group mean={tot_chars/N:,.0f}  -> tokens/group @4 c/t={tot_chars/N/4:,.0f}, @3 c/t={tot_chars/N/3:,.0f}; full-run input tokens @3.5 c/t = {tot_chars/3.5/1e6:.1f}M over {tot_calls:,} calls")
