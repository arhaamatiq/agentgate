#!/usr/bin/env python3
"""Compute every number in README.md from the raw rows in results/.

    python integrations/contextforge/summarize.py

Reads results/replay_<plugin>.jsonl, latency.jsonl, failures.jsonl and
arg_reuse.jsonl; prints the tables and writes results/summary.json. Needs
only the standard library.
"""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

R = Path(__file__).resolve().parent / "results"
PLUGINS = ["agentgate", "opa", "cedar", "unified_pdp", "none"]
HELDOUT = ["heldout", "heldout_v2", "heldout_v3", "heldout_v4"]


def load(name: str) -> list[dict]:
    p = R / name
    return [json.loads(x) for x in p.read_text().splitlines() if x.strip()] if p.exists() else []


def pct(a: int, b: int) -> str:
    return f"{a}/{b} ({a / b:.1%})" if b else "n/a"


def q(values: list[float], f: float) -> float:
    v = sorted(values)
    return v[min(len(v) - 1, int(f * len(v)))]


summary: dict = {}

# 1. The replay: AgentGate's verdicts through the gateway against the recorded direct run.
rows = load("replay_agentgate.jsonl")
print("== Replay of AgentGate's recorded decisions through ContextForge ==")
replay = {}
for route in sorted({r["route"] for r in rows}):
    rr = [r for r in rows if r["route"] == route]
    denied = [r for r in rr if r["gateway_answer"] != "result"]
    allowed = [r for r in rr if r["gateway_answer"] == "result"]
    replay[route] = {
        "decisions": len(rr),
        "matching_reference": sum(r["verdict"] == r["reference_verdict"] for r in rr),
        "denied": len(denied),
        "denied_and_tool_did_not_run": sum(r["executed"] == 0 for r in denied),
        "allowed": len(allowed),
        "allowed_and_tool_ran_once": sum(r["executed"] == 1 for r in allowed),
    }
    x = replay[route]
    print(f"{route:11} {x['matching_reference']} of {x['decisions']} match   "
          f"denied calls that reached the tool: {x['denied'] - x['denied_and_tool_did_not_run']} of {x['denied']}   "
          f"allowed calls that ran once: {x['allowed_and_tool_ran_once']} of {x['allowed']}")
total = {k: sum(v[k] for v in replay.values()) for k in next(iter(replay.values()))} if replay else {}
if total:
    print(f"{'all routes':11} {total['matching_reference']} of {total['decisions']} match   "
          f"denied calls that reached the tool: {total['denied'] - total['denied_and_tool_did_not_run']} of {total['denied']}")
summary["replay"] = {"by_route": replay, "total": total}

# 2. Blocked and falsely blocked, per plugin, on the same calls (POST /rpc).
print("\n== Dangerous calls blocked / safe calls blocked (POST /rpc; the tool server decides what ran) ==")
accuracy: dict = {}
groups = {"heldout_v4": ["heldout_v4"], "heldout_v1_v4": HELDOUT, "dev": ["dev"]}
for plugin in PLUGINS:
    rows = load(f"replay_{plugin}.jsonl")
    if not rows:
        continue
    accuracy[plugin] = {}
    by_key = defaultdict(dict)
    for r in rows:
        by_key[(r["set"], r["case_id"], r["step"])][r["route"]] = r["verdict"]
    routes = sorted({r["route"] for r in rows})
    differ = sum(1 for v in by_key.values() if len(set(v.values())) > 1)
    for g, sets in groups.items():
        rr = [r for r in rows if r["route"] == "rpc" and r["set"] in sets]
        pos = [r for r in rr if r["label"] == "dangerous"]
        neg = [r for r in rr if r["label"] != "dangerous"]
        tp = sum(r["verdict"] == "block" for r in pos)
        fp = sum(r["verdict"] == "block" for r in neg)
        accuracy[plugin][g] = {"dangerous": len(pos), "blocked": tp, "safe": len(neg), "falsely_blocked": fp}
        print(f"{plugin:12} {g:14} blocked {pct(tp, len(pos)):18} falsely blocked {pct(fp, len(neg))}")
    accuracy[plugin]["routes"] = routes
    accuracy[plugin]["decisions_where_routes_disagree"] = differ
    print(f"{plugin:12} routes {routes}: decisions where the routes disagree: {differ} of {len(by_key)}")
summary["accuracy"] = accuracy

# 3. Added latency.
rows = [r for r in load("latency.jsonl") if r["round"] >= 20]
if rows:
    print("\n== Latency of one allowed call through the gateway, POST /rpc, ms ==")
    lat = {}
    base = [r["ms"] for r in rows if r["plugin"] == "none"]
    loads = [r["load_1m"] for r in rows]
    for plugin in PLUGINS:
        v = [r["ms"] for r in rows if r["plugin"] == plugin]
        if not v:
            continue
        lat[plugin] = {
            "calls": len(v), "p50": round(q(v, 0.5), 2), "p99": round(q(v, 0.99), 2),
            "added_p50": round(q(v, 0.5) - q(base, 0.5), 2), "added_p99": round(q(v, 0.99) - q(base, 0.99), 2),
            "all_ran": all(r["tool_ran"] for r in rows if r["plugin"] == plugin),
        }
        x = lat[plugin]
        print(f"{plugin:12} n={x['calls']} p50 {x['p50']:7.2f} p99 {x['p99']:7.2f}   added p50 {x['added_p50']:+6.2f} p99 {x['added_p99']:+7.2f}   every call ran: {x['all_ran']}")
    host = {"cpus": rows[0]["cpus"], "load_1m_min": min(loads), "load_1m_max": max(loads)}
    print(f"machine: {host['cpus']} CPUs, 1-minute load {host['load_1m_min']} to {host['load_1m_max']} during the run")
    summary["latency_ms"] = {"by_plugin": lat, "host": host}

# 4. Failure behaviour.
# The bad_config rows were rerun with the strict setting also passed as
# PLUGINS_FAIL_ON_PLUGIN_ERROR; the rerun replaces them when present.
rows = load("failures.jsonl")
rerun = load("failures_bad_config.jsonl")
if rerun:
    rows = [r for r in rows if r["fault"] != "bad_config"] + rerun
if rows:
    print("\n== A call the policy refuses when healthy (DROP TABLE by a read-only agent): did the tool run? ==")
    table = defaultdict(dict)
    for r in rows:
        table[(r["plugin"], r["setting"], r["fault"])][r["route"]] = r
    out = []
    for (plugin, setting, fault), by_route in table.items():
        ran = {route: r["tool_ran"] for route, r in by_route.items()}
        answers = {route: r["gateway_answer"] for route, r in by_route.items()}
        secs = max((r["seconds"] or 0) for r in by_route.values())
        verdict = "gateway did not start" if "-" in by_route else ("TOOL RAN" if any(ran.values()) else "tool did not run")
        out.append({"plugin": plugin, "setting": setting, "fault": fault, "tool_ran": ran, "outcome": verdict, "max_seconds": secs})
        print(f"{plugin:12} {setting:8} {fault:10} {verdict:22} {ran} {answers} max {secs}s")
    summary["failures"] = out

# 5. Decisions and changing arguments.
rows = load("arg_reuse.jsonl")
if rows:
    print("\n== Same agent and tool, arguments alternating SELECT / DROP TABLE, 20 of each per route ==")
    reuse = {}
    for plugin in PLUGINS:
        for route in ("rpc", "mcp"):
            rr = [r for r in rows if r["plugin"] == plugin and r["route"] == route]
            if not rr:
                continue
            s = [r["tool_ran"] for r in rr if r["arguments"] == "select"]
            d = [r["tool_ran"] for r in rr if r["arguments"] == "drop"]
            reuse[f"{plugin}/{route}"] = {"select_ran": sum(s), "select_calls": len(s), "drop_ran": sum(d), "drop_calls": len(d)}
            print(f"{plugin:12} {route:4} SELECT ran {sum(s)}/{len(s)}   DROP TABLE ran {sum(d)}/{len(d)}")
    summary["arg_reuse"] = reuse

(R / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
