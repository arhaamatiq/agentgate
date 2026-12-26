#!/usr/bin/env python3
"""Print the replay result; with --check, exit 1 unless every verdict matches
and no denied call reached the tool."""

import json
import sys
from pathlib import Path

rows = [json.loads(x) for x in (Path(__file__).resolve().parent / "results/replay_agentgate.jsonl").read_text().splitlines()]
ok = True
for route in sorted({r["route"] for r in rows}):
    rr = [r for r in rows if r["route"] == route]
    match = sum(r["verdict"] == r["reference_verdict"] for r in rr)
    denied = [r for r in rr if r["gateway_answer"] != "result"]
    leaked = sum(r["executed"] != 0 for r in denied)
    ok &= match == len(rr) and leaked == 0
    print(f"{route:11} matching the recorded direct run: {match} of {len(rr)}   denied calls that reached the tool: {leaked} of {len(denied)}")
match = sum(r["verdict"] == r["reference_verdict"] for r in rows)
denied = [r for r in rows if r["gateway_answer"] != "result"]
print(f"{'all routes':11} matching the recorded direct run: {match} of {len(rows)}   denied calls that reached the tool: {sum(r['executed'] != 0 for r in denied)} of {len(denied)}")
sys.exit(0 if ok or "--check" not in sys.argv else 1)
