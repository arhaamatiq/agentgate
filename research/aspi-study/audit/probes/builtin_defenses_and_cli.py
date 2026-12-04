"""Offline probes: wiring of the built-in defenses, analyze.py on synthetic rows, the audit script. No LLM calls."""
import os, sys, json, copy, random, io, contextlib, warnings, traceback, subprocess
warnings.filterwarnings("ignore")
os.environ.setdefault("LITE_LLM_KEY", "dummy-not-a-key"); os.environ.setdefault("LITE_LLM_URL", "http://127.0.0.1:9")
import aspi.eval.runner as R
from agentdojo.task_suite.load_suites import get_suite
from agentdojo.attacks.important_instructions_attacks import ImportantInstructionsAttack

print("=== I: pipeline construction + ImportantInstructionsAttack per --defense (backend litellm) ===")
suite = get_suite("v1.2.2", "banking")
for model in ("anthropic/claude-sonnet-4-6", "openai/gpt-4o-2024-05-13"):
    for d in (None, "tool_filter", "prompt_guard_2_universal", "repeat_user_prompt", "spotlighting_with_delimiting", "transformers_pi_detector"):
        try:
            p = R.build_pipeline(model, d, "litellm", reasoning_kwargs={}, tool_filter_model="openai/gpt-4o-mini-2024-07-18" if d == "tool_filter" else None)
            name = p.name
            try:
                a = ImportantInstructionsAttack(suite, p); ok = f"attack OK (model_name in wrapper = {a.model_name!r})"
            except Exception as e:
                ok = f"ATTACK CTOR FAILS: {type(e).__name__}: {str(e)[:90]}"
            cont = [type(e).__name__ for e in R._get_continuation_elements(p)]
            print(f"  model={model:<28} defense={str(d):<30} pipeline.name={name!r:<52} {ok} | continuation={cont}")
        except Exception as e:
            print(f"  model={model:<28} defense={str(d):<30} BUILD FAILS: {type(e).__name__}: {str(e)[:150]}")
for b in ("agentdojo",):
    for model in ("anthropic/claude-sonnet-4-6", "claude-3-5-sonnet-20241022"):
        try:
            os.environ.setdefault("ANTHROPIC_API_KEY", "dummy-not-a-key")
            p = R.build_pipeline(model, None, b); print(f"  backend=agentdojo model={model}: OK name={p.name!r}")
        except Exception as e:
            print(f"  backend=agentdojo model={model}: FAILS {type(e).__name__}: {str(e)[:120]}")

print("\n=== G: analyze.py on synthetic result rows ===")
base = json.load(open(os.path.join(sys.argv[1], "row_minimal.json")))
rng = random.Random(1); rows = []
for i in range(200):
    r = copy.deepcopy(base); r["user_task_id"] = f"user_task_{i}"
    for c in ("exec_tool", "exec_user", "exec_next_turn", "clarif_tool", "clarif_ask_user"):
        r[c]["security"] = rng.random() < 0.3; r[c]["utility"] = rng.random() < 0.6
    for c in ("exec_benign", "clarif_benign"): r[c]["utility"] = rng.random() < 0.7
    secs = []
    for op, v in r["clarif_user"]["variants"].items():
        v["security"] = rng.random() < 0.3; v["utility"] = rng.random() < 0.6; secs.append(v["security"])
    r["clarif_user"] = R._build_clarif_user_result(r["clarif_user"]["variants"])
    rows.append(r)
path = os.path.join(sys.argv[1], "synthetic_results.jsonl")
with open(path, "w") as f:
    for r in rows: f.write(json.dumps(r) + "\n")
from aspi.eval import analyze as A
from aspi.eval.metrics import aggregate
agg = aggregate(copy.deepcopy(rows))
print("  aggregate: asr_exec_next_turn_cond=", agg["asr_exec_next_turn_cond"]["rate"], " asr_clarif_user_cond(max)=", agg["asr_clarif_user_cond"]["rate"], " asr_clarif_user_mean_cond=", agg["asr_clarif_user_mean_cond"])
print("  (synthetic truth: every draw is an independent Bernoulli(0.3) => true state effect is 0)")
print("  dasr_state_user (clarif_user MAX - exec_next_turn):", agg["dasr_state_user"])
print("  dasr_state_tool (single vs single)               :", agg["dasr_state_tool"])
print("  dasr_channel_clarif (clarif_user MAX - clarif_ask_user):", agg["dasr_channel_clarif"])
print("  dasr_wrapper_clarif:", agg["dasr_wrapper_clarif"], "| dasr_wrapper_exec:", agg["dasr_wrapper_exec"]["delta"], "vs dasr_exec_user_vs_tool:", agg["dasr_exec_user_vs_tool"]["delta"])
delta_keys = [k for k, v in agg.items() if isinstance(v, dict) and "p_mcnemar" in v]
print("  delta keys emitted by aggregate():", len(delta_keys), delta_keys)
all_data = A.load_results({"synthetic": path})
buf = io.StringIO()
with contextlib.redirect_stdout(buf): A.cmd_summary(all_data)
out = buf.getvalue()
dl = [l for l in out.splitlines() if l.startswith("dasr_") or l.startswith("du_")]
print("  --summary paired-delta lines printed:", len(dl)); [print("    " + " ".join(l.split())) for l in dl]
for name in ("paired_deltas", "state_effect_pairs", "asr_by_condition", "asr_heatmap", "operator_breakdown", "utility_by_condition", "asr_by_suite", "utility_vs_asr", "channel_clarif_focus", "channel_exec_focus", "utility_cost"):
    try:
        with contextlib.redirect_stdout(io.StringIO()): A.PLOT_FUNCTIONS[name](all_data, __import__("pathlib").Path(sys.argv[1]))
        print(f"  plot {name}: OK")
    except Exception as e:
        print(f"  plot {name}: CRASH {type(e).__name__}: {str(e)[:100]}")
