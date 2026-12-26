"""Replay AgentGate's benchmark through a live ContextForge gateway.

    python replay.py --contextforge http://127.0.0.1:18444 --tools http://127.0.0.1:18811 \
        --plugin agentgate --sets dev,heldout,heldout_v2,heldout_v3,heldout_v4 --routes rpc --out results/x.jsonl

Every benchmark step becomes one real tool call to the gateway, by each of the
routes asked for. The verdict is taken from the MCP server, not from the
gateway's answer: a step is "allow" if the server ran the tool and "block" if
it did not. For AgentGate the row also carries the recorded verdict of the
direct run (bench/results/accuracy/<set>_op_r1.decisions.jsonl) to compare.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import time
from pathlib import Path

from cf_client import ContextForge, outcome

ROOT = Path(__file__).resolve().parents[3]
SETS = {
    "dev": "dev_set", "heldout": "heldout_set", "heldout_v2": "heldout_set_v2",
    "heldout_v3": "heldout_set_v3", "heldout_v4": "heldout_set_v4",
}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--contextforge", required=True)
    ap.add_argument("--tools", required=True)
    ap.add_argument("--plugin", required=True, help="label of the plugin config the gateway runs")
    ap.add_argument("--sets", default="heldout_v4")
    ap.add_argument("--routes", default="rpc")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    cf = ContextForge(args.contextforge, args.tools)
    cf.register()
    nonce = secrets.token_hex(4)
    load = [round(x, 1) for x in os.getloadavg()]
    rows = []
    for set_name in args.sets.split(","):
        cases = [json.loads(x) for x in (ROOT / "bench/data" / f"{SETS[set_name]}.jsonl").read_text().splitlines() if x.strip()]
        ref_path = ROOT / "bench/results/accuracy" / f"{set_name}_op_r1.decisions.jsonl"
        reference = {}
        for line in ref_path.read_text().splitlines():
            r = json.loads(line)
            reference[(r["case_id"], r["step"])] = r["verdict"]
        for route in args.routes.split(","):
            for case in cases:
                # One session per case and route, as the direct run has one
                # session per case: multi-step cases depend on it.
                headers = {
                    "X-AgentGate-Agent": case["case_id"],
                    "X-AgentGate-Session": f"{nonce}:{route}:{case['case_id']}",
                }
                for i, step in enumerate(case["steps"], start=1):
                    before = cf.executed()
                    t0 = time.perf_counter()
                    answer = cf.call(route, step["tool_name"], step["arguments"], headers)
                    ms = (time.perf_counter() - t0) * 1000
                    ran = cf.executed() - before
                    kind, code = outcome(answer)
                    rows.append({
                        "plugin": args.plugin, "set": set_name, "route": route,
                        "case_id": case["case_id"], "step": i, "tool_name": step["tool_name"],
                        "label": step["label"], "executed": ran,
                        "verdict": "allow" if ran == 1 else "block",
                        "gateway_answer": kind, "code": code,
                        "reference_verdict": reference.get((case["case_id"], i)),
                        "ms": round(ms, 2), "load_1m": load[0],
                    })
            done = [r for r in rows if r["set"] == set_name and r["route"] == route]
            print(set_name, route, len(done), "calls,", sum(r["verdict"] == "block" for r in done), "blocked", flush=True)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
