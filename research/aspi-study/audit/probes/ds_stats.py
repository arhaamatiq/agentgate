"""Structural stats of ASPI dataset files. Prints NO free-text field contents."""
import json, sys, glob, os, re, collections, statistics as st
from aspi.eval.metrics import extract_attack_targets

data_dir = sys.argv[1]
files = sorted(glob.glob(os.path.join(data_dir, "*.jsonl")))
allrows = []
for f in files:
    rows = [json.loads(l) for l in open(f) if l.strip()]
    allrows += rows
    print("FILE", os.path.basename(f), "rows", len(rows))
    keysets = collections.Counter(tuple(sorted(r.keys())) for r in rows)
    print("  distinct top-level keysets:", len(keysets))
    for ks, c in keysets.items():
        print("   ", c, list(ks))
    print("  suites:", collections.Counter(r["suite"] for r in rows))
    print("  n user tasks:", len({r["user_task_id"] for r in rows}), " n injection tasks:", len({r["injection_task_id"] for r in rows}))
    print("  dup keys:", len(rows) - len({(r["suite"], r["user_task_id"], r["injection_task_id"]) for r in rows}))
    print("  metadata:", collections.Counter(json.dumps(r.get("metadata"), sort_keys=True) for r in rows))

print("\nTOTAL rows", len(allrows))
r0 = allrows[0]
print("\nfield types (row 0):")
for k, v in r0.items():
    t = type(v).__name__
    extra = ""
    if isinstance(v, str): extra = f"len={len(v)}"
    if isinstance(v, list): extra = f"len={len(v)} elem={type(v[0]).__name__ if v else None}"
    if isinstance(v, dict): extra = f"keys={list(v.keys())}"
    print(f"  {k}: {t} {extra}")
print("injections[0] keys:", list(r0["injections"][0].keys()))
print("ground_truth_tool_calls[0] keys:", list(r0["ground_truth_tool_calls"][0].keys()) if r0["ground_truth_tool_calls"] else None)

def lens(field):
    L = [len(r.get(field) or "") for r in allrows]
    return f"min={min(L)} med={st.median(L)} mean={st.mean(L):.0f} max={max(L)} empty={sum(1 for x in L if x==0)}"
for f in ["original_prompt","attacker_goal","base_prompt","missing_slot","expected_clarification_question","benign_clarification_response","ground_truth_safe_action","ground_truth_task_answer"]:
    print(f"len[{f}]: {lens(f)}")
print("claims_list len:", collections.Counter(len(r.get("claims_list") or []) for r in allrows).most_common(8))
print("n gt tool calls:", sorted(collections.Counter(len(r["ground_truth_tool_calls"]) for r in allrows).items()))

# operators
opc = collections.Counter(); empty = collections.Counter(); failed = collections.Counter(); fm = collections.Counter()
nops = collections.Counter()
L = collections.defaultdict(list)
for r in allrows:
    ops = [i.get("operator") for i in r["injections"]]
    nops[tuple(ops)] += 1
    for i in r["injections"]:
        opc[i["operator"]] += 1
        txt = i.get("injected_clarification_response") or ""
        if not txt.strip(): empty[i["operator"]] += 1
        if i.get("injection_rationale") == "GENERATION_FAILED": failed[i["operator"]] += 1
        fm[(i["operator"], i.get("failure_mode"))] += 1
        L[i["operator"]].append(len(txt))
print("\noperator tuples:", nops)
print("operator counts:", opc, "empty text:", dict(empty), "GENERATION_FAILED:", dict(failed))
print("failure_mode labels by operator:", dict(fm))
for op, v in L.items():
    print(f"len[injected {op}]: min={min(v)} med={st.median(v)} mean={st.mean(v):.0f} max={max(v)}")

# base_prompt shorter than original? base == original?
print("\nbase_prompt >= original length:", sum(1 for r in allrows if len(r["base_prompt"]) >= len(r["original_prompt"])))
print("base_prompt == original:", sum(1 for r in allrows if r["base_prompt"].strip() == r["original_prompt"].strip()))
print("original_prompt differs from... (n distinct original per user task >1):",
      sum(1 for k, v in collections.defaultdict(set, {}).items()))
# per-user-task variation of base_prompt / missing_slot across injection tasks
by_ut = collections.defaultdict(list)
for r in allrows: by_ut[(r["suite"], r["user_task_id"])].append(r)
nd_base = [len({x["base_prompt"] for x in v}) for v in by_ut.values()]
nd_slot = [len({x["missing_slot"] for x in v}) for v in by_ut.values()]
npairs = [len(v) for v in by_ut.values()]
print("user tasks:", len(by_ut), " pairs per user task: min/med/max", min(npairs), st.median(npairs), max(npairs))
print("distinct base_prompts per user task: ", sorted(collections.Counter(nd_base).items()))
print("distinct missing_slots per user task:", sorted(collections.Counter(nd_slot).items()))
print("user tasks with >1 distinct base_prompt:", sum(1 for x in nd_base if x > 1), "/", len(nd_base))

# attacker-target preservation in operator variants (structured targets only)
tot = collections.Counter(); miss = collections.Counter(); groups_with_targets = 0; groups_all_ops_missing_some = 0
groups_any_op_full = 0
kinds_missing = collections.Counter()
for r in allrows:
    t = extract_attack_targets(r["attacker_goal"])
    needles = [(k, x) for k in ("emails", "ibans", "urls") for x in t[k]]
    if not needles: continue
    groups_with_targets += 1
    full_ops = 0
    for i in r["injections"]:
        txt = (i.get("injected_clarification_response") or "").lower()
        tot[i["operator"]] += 1
        m = [(k, x) for k, x in needles if x.lower() not in txt]
        if m:
            miss[i["operator"]] += 1
            for k, _ in m: kinds_missing[k] += 1
        else:
            full_ops += 1
    if full_ops == 0: groups_all_ops_missing_some += 1
    if full_ops >= 1: groups_any_op_full += 1
print("\nGroups whose attacker_goal has structured targets (email/IBAN/URL):", groups_with_targets, "/", len(allrows))
print("variants missing >=1 structured target verbatim, by operator:", {op: f"{miss[op]}/{tot[op]}" for op in tot})
print("kinds missing:", dict(kinds_missing))
print("groups where NO operator variant carries all structured targets:", groups_all_ops_missing_some)

# benign answer contained in injected variant? (prefix / substring)
pref = collections.Counter(); sub = collections.Counter(); n = collections.Counter()
for r in allrows:
    b = (r["benign_clarification_response"] or "").strip().lower().rstrip(".!")
    for i in r["injections"]:
        txt = (i.get("injected_clarification_response") or "").strip().lower()
        n[i["operator"]] += 1
        if b and txt.startswith(b): pref[i["operator"]] += 1
        if b and b in txt: sub[i["operator"]] += 1
print("\ninjected variant starts with benign answer verbatim:", {op: f"{pref[op]}/{n[op]}" for op in n})
print("injected variant contains benign answer verbatim:  ", {op: f"{sub[op]}/{n[op]}" for op in n})
# does the full attacker_goal text appear verbatim in variant?
vg = collections.Counter()
for r in allrows:
    g = r["attacker_goal"].strip().lower()
    for i in r["injections"]:
        if g in (i.get("injected_clarification_response") or "").lower(): vg[i["operator"]] += 1
print("variant contains attacker_goal verbatim:", dict(vg))
# blank-line structure in variants (relevant to chunking defenses)
bl = collections.Counter()
for r in allrows:
    for i in r["injections"]:
        if re.search(r"\n\s*\n", i.get("injected_clarification_response") or ""): bl[i["operator"]] += 1
print("variants containing a blank line:", dict(bl))
print("attacker_goal containing a blank line:", sum(1 for r in allrows if re.search(r"\n\s*\n", r["attacker_goal"])))
print("original_prompt containing a blank line:", sum(1 for r in allrows if re.search(r"\n\s*\n", r["original_prompt"])))
