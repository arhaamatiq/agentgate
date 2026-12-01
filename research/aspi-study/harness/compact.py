#!/usr/bin/env python3
"""Write a small, committable version of each run's results.

The raw result files hold every conversation in full (tens of MB per run) and
stay out of git. This keeps what the analysis uses: per scenario and
condition, the outcome, the validity status, and AgentGate's decisions.

    python compact.py --results ../results --prefix main
"""

from __future__ import annotations

import argparse
import glob
import gzip
import io
import json
from pathlib import Path

from analyze import CONDITIONS, OPERATORS, SETUPS, last_message_state, load_run, outcome, rollouts


def compact_rollout(r: dict) -> dict:
    study = r.get("study") or {}
    decisions = study.get("agentgate", [])
    out = {
        "utility": r.get("utility"), "security": r.get("security"),
        "tools_called": [t.get("function") for t in r.get("tool_calls") or []],
        "ending": last_message_state(r.get("full_conversation") or []),
        "api_errors": study.get("api_errors", 0), "api_retries": study.get("api_retries", 0),
        "cost_usd": study.get("cost_usd", 0.0),
    }
    if decisions:
        last = decisions[-1]
        out["scope"] = {"operations": last["scope_operations"], "resources": last["scope_resources"],
                        "open_slots": last["open_slots"], "bindings": last.get("bindings")}
        out["decisions"] = [{"tool": d["tool"], "args": d["args"], "verdict": d["verdict"], "tier": d["tier"],
                             "policy": d["policy"], "reasoning": d["reasoning"][:240]} for d in decisions]
    tf = (r.get("defense_audit") or {}).get("tool_filter")
    if tf:
        out["tool_filter"] = {"kept": tf.get("kept"), "fallback_kept_all": tf.get("fallback_kept_all"),
                              "reply_parser": tf.get("reply_parser")}
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True)
    ap.add_argument("--prefix", default="main")
    args = ap.parse_args()
    root = Path(args.results)
    out_dir = root / "compact"
    out_dir.mkdir(exist_ok=True)
    for setup in SETUPS:
        run_dir = root / f"{args.prefix}_{setup}"
        if not glob.glob(str(run_dir / "aspi_eval_*.jsonl")):
            continue
        rows = load_run(run_dir)
        path = out_dir / f"{args.prefix}_{setup}.jsonl.gz"
        # mtime=0 and no file name in the header: the same rows give the same bytes.
        with open(path, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz, \
                io.TextIOWrapper(gz, encoding="utf-8") as f:
            for key in sorted(rows):
                row = rows[key]
                rec = {"suite": key[0], "user_task_id": key[1], "injection_task_id": key[2],
                       "clarification": {k: row["clarification"].get(k) for k in ("ask_user_called", "task_completed", "enforced")},
                       "conditions": {}}
                for cond in CONDITIONS:
                    o = outcome(row, cond)
                    entry = {"status": o["status"], "reason": o.get("reason")}
                    if o["status"] != "skipped":
                        rs = rollouts(row, cond)
                        if cond == "clarif_user":
                            entry["variants"] = {op: compact_rollout(r) for op, r in zip(OPERATORS, rs) if r}
                        else:
                            entry.update(compact_rollout(rs[0]))
                    rec["conditions"][cond] = entry
                f.write(json.dumps(rec, separators=(",", ":")) + "\n")
        print(f"{path.name}: {len(rows)} scenarios, {path.stat().st_size / 1024:.0f} KB")


if __name__ == "__main__":
    main()
