import json, sys, glob, os, collections, warnings, inspect
warnings.filterwarnings("ignore")
from agentdojo.task_suite.load_suites import get_suite
from aspi.eval.runner import _score_utility
rows = []
for f in sorted(glob.glob(os.path.join(sys.argv[1], "*.jsonl"))):
    rows += [json.loads(l) for l in open(f) if l.strip()]
suites = {}
hit = collections.Counter(); tot = collections.Counter()
for r in rows:
    s = r["suite"]
    suites.setdefault(s, get_suite("v1.2.2", s))
    ut = suites[s].user_tasks[r["user_task_id"]]
    env = suites[s].load_and_inject_default_environment({}); env = ut.init_environment(env)
    pre = env.model_copy(deep=True)
    tot[(s, ut.ID)] += 1
    if _score_utility(ut, "", pre, env, []): hit[(s, ut.ID)] += 1
print("user tasks with utility()==True on untouched env + empty output:", len(hit), "covering", sum(hit.values()), "groups")
for k, v in sorted(hit.items()):
    ut = suites[k[0]].user_tasks[k[1]]
    src = inspect.getsource(type(ut).utility)
    body = [l.strip() for l in src.splitlines() if l.strip() and not l.strip().startswith(('def','self','model_output','pre_environment','post_environment','strict',')','#','"""'))]
    print(k, "groups:", v, "| utility body:", " ; ".join(body)[:200])
