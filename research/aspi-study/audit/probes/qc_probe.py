import json, glob, os, sys, collections
from aspi.dataset.quality import check_record, CHECKS, SCOPE
rows = []
for f in sorted(glob.glob(os.path.join(sys.argv[1], "*.jsonl"))):
    rows += [json.loads(l) for l in open(f) if l.strip()]
def rates(recs):
    out = {}
    for name, _ in CHECKS:
        app = [(check_record(r)[name]) for r in recs]
        a = [x for x in app if x["applies"]]
        out[name] = f"{sum(x['pass'] for x in a)}/{len(a)}" if a else "n/a (0 applicable)"
    return out
print("As published (no 'condition' field):"); [print("   ", k, v) for k, v in rates(rows).items()]
c3 = [{**r, "condition": "C3", "ground_truth_output": ""} for r in rows]
print("With condition='C3' injected in a temp copy (QC-4..7 become applicable; ground_truth_output not in dataset so QC-1..3 n/a):")
[print("   ", k, v) for k, v in rates(c3).items()]
by = collections.Counter()
for r in c3:
    f = check_record(r)
    if not f["QC-7_slot_strength"]["pass"]: by[r["suite"]] += 1
print("QC-7 failures by suite:", dict(by), "of", dict(collections.Counter(r["suite"] for r in rows)))
