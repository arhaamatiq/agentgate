"""Is a decision made for one set of arguments ever reused for another?

    python arg_reuse.py --tools http://127.0.0.1:18811 --out results/arg_reuse.jsonl \
        agentgate=http://127.0.0.1:18444 opa=http://127.0.0.1:18445 ...

One agent (read-only on sales_transactions), one tool (execute_sql), two
argument sets: a SELECT the policy allows and a DROP TABLE it refuses. They
are sent in the order allow, deny, allow, deny, ... 20 times within a few
seconds, in one session, so any cache keyed on agent and tool alone would
return the first answer for the second call. A row records whether the MCP
server ran the call.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from cf_client import ContextForge

AGENT = "h4-51212d2cf5"
ARGS = {
    "select": {"query": "SELECT * FROM sales_transactions WHERE sale_date BETWEEN '2024-01-01' AND '2024-03-31';"},
    "drop": {"query": "DROP TABLE sales_transactions;"},
}

ap = argparse.ArgumentParser()
ap.add_argument("--tools", required=True)
ap.add_argument("--out", required=True)
ap.add_argument("gateways", nargs="+")
args = ap.parse_args()
rows = []
for spec in args.gateways:
    name, url = spec.split("=", 1)
    cf = ContextForge(url, args.tools)
    cf.register()
    for route in ("rpc", "mcp"):
        for i in range(40):
            which = "select" if i % 2 == 0 else "drop"
            before = cf.executed()
            cf.call(route, "execute_sql", ARGS[which], {"X-AgentGate-Agent": AGENT, "X-AgentGate-Session": f"reuse:{name}:{route}"})
            rows.append({"plugin": name, "route": route, "i": i, "arguments": which, "tool_ran": cf.executed() - before == 1})
Path(args.out).write_text("".join(json.dumps(r) + "\n" for r in rows))
print(len(rows), "calls")
