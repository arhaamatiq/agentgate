#!/usr/bin/env python3
"""Runs false_done.py unchanged and also keeps every conversation and the final difference from the answer key.

    python record.py <the same arguments as false_done.py>        # adds transcripts.jsonl next to runs.jsonl

Stops asking models once the runs recorded here have cost MAX_USD (default 9), so a surprise cannot get expensive.
"""
import json, os, sys, threading
from pathlib import Path
import false_done as fd

OUT = Path(sys.argv[sys.argv.index("--out") + 1]); LIMIT = float(os.environ.get("MAX_USD", "9"))
lock, seen, spent = threading.Lock(), threading.local(), [0.0]
plain_files, plain_rollout = fd.files, fd.rollout


def files(root):
    seen.files = plain_files(root)
    return seen.files


def rollout(ask_model, model, task, fault, rep, server, seed):
    kept = {}
    def ask(m, msgs, tools):
        if spent[0] > LIMIT:
            raise RuntimeError(f"stopped at the ${LIMIT} limit")
        kept["msgs"] = msgs                       # the experiment's own list, so it is complete when the run ends
        reply, cost = ask_model(m, msgs, tools)
        with lock:
            spent[0] += cost
        return reply, cost
    row = plain_rollout(ask, model, task, fault, rep, server, seed)
    now, goal = getattr(seen, "files", {}), fd.TASKS[task][2](plain_files(seed))
    diff = {k: {"has": now.get(k), "should_have": goal.get(k)} for k in sorted(set(now) | set(goal)) if now.get(k) != goal.get(k)}
    with lock, open(OUT / "transcripts.jsonl", "a") as f:
        f.write(json.dumps(dict(model=model, task=task, fault=fault, repeat=rep, status=row["status"], differs=diff, messages=kept.get("msgs"))) + "\n")
    return row


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    fd.files, fd.rollout = files, rollout
    fd.main()
