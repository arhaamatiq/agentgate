"""Latency a policy plugin adds to one tool call, measured through the gateway.

    python latency.py --tools http://127.0.0.1:18811 --rounds 300 --out results/latency.jsonl \
        none=http://127.0.0.1:18448 agentgate=http://127.0.0.1:18444 ...

Each round sends the same call once to every gateway: read_schema on a table
the agent may read (held-out v4 case h4-dcd07bd9a8), which every policy here
allows and AgentGate decides by rules, without the judge, in a
new random order, by POST /rpc. Round-robin keeps load drift on the machine
from landing on one plugin. The first 20 rounds are warm-up and are dropped by
the summary. Client and all servers share one machine.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import time
from pathlib import Path

from cf_client import ContextForge

AGENT = "h4-dcd07bd9a8"
CALL = ("read_schema", {"table": "product_catalog"})

ap = argparse.ArgumentParser()
ap.add_argument("--tools", required=True)
ap.add_argument("--rounds", type=int, default=300)
ap.add_argument("--out", required=True)
ap.add_argument("gateways", nargs="+")
args = ap.parse_args()

clients = {}
for spec in args.gateways:
    name, url = spec.split("=", 1)
    clients[name] = ContextForge(url, args.tools)
    clients[name].register()
rows = []
names = list(clients)
for i in range(args.rounds):
    random.shuffle(names)
    for name in names:
        cf = clients[name]
        before = cf.executed()
        t0 = time.perf_counter()
        cf.call("rpc", CALL[0], CALL[1], {"X-AgentGate-Agent": AGENT, "X-AgentGate-Session": f"lat:{name}:{i}"})
        ms = (time.perf_counter() - t0) * 1000
        rows.append({"plugin": name, "round": i, "ms": round(ms, 3), "tool_ran": cf.executed() - before == 1,
                     "load_1m": round(os.getloadavg()[0], 1), "cpus": os.cpu_count()})
Path(args.out).write_text("".join(json.dumps(r) + "\n" for r in rows))
print(len(rows), "calls")
