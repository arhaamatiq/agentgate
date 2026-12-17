"""Replay the dev benchmark through Microsoft Agent Framework and ACS.

    python -m replay --gateway http://127.0.0.1:18091 --check

The published accuracy numbers come from sending each benchmark step straight
to the gateway's /v1/check (bench/accuracy/run_accuracy.py). This run sends the
same steps the way a real agent would. Each of the 370 cases becomes one Agent
Framework run: a scripted model asks for the case's tool calls in order, the
framework's own agent loop dispatches them, and its agent-hooks middleware
asks ACS before each one, which asks the gateway. The tools are stubs that
record whether they ran.

A step counts as allowed only if its tool actually ran, so the comparison is
on what the framework enforced, not on what the gateway answered. The result
is checked against two things: the committed reference run, and a direct run
made by the benchmark's own code against the same gateway a moment earlier.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import secrets
import sys
import time
import warnings
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path
from typing import Any

import httpx
from agent_framework import Agent, create_agent_hooks_middleware

from agentgate_acs import agentgate_interceptor
from replay.scripted import ScriptedChatClient, stub_tools

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "bench" / "accuracy"))
from run_accuracy import SETS, git_rev, metrics, run_case  # noqa: E402

TIMEOUT = 60.0
POINT = "pre_tool_call"


class Timed:
    """Times the interceptor at the tool-call point and keeps its verdicts."""

    def __init__(
        self, inner: Any, client: ScriptedChatClient, seen: dict[int, tuple[Any, float]]
    ) -> None:
        self._inner, self._client, self._seen = inner, client, seen
        self.name = inner.name

    async def intercept(self, context: Any) -> Any:
        if context["interception_point"] != POINT:
            return await self._inner.intercept(context)
        started = time.perf_counter()
        verdict = await self._inner.intercept(context)
        self._seen[self._client.turn] = (verdict, time.perf_counter() - started)
        return verdict


async def run_agent(gateway: str, case: dict, nonce: str, sem: asyncio.Semaphore) -> list[dict]:
    """One Agent Framework run for one case. Returns a row per step."""
    async with sem:
        steps = [(s["tool_name"], s["arguments"]) for s in case["steps"]]
        # The same identity, task and scope run_accuracy.py sends, so the
        # judge sees the same prompts and the recorded responses apply.
        scope = dict(case["scope"])
        scope["task"] = case["task"]
        client = ScriptedChatClient(steps)
        executed: set[int] = set()
        answered: dict[int, tuple[dict, float]] = {}
        intercepted: dict[int, tuple[Any, float]] = {}

        interceptor = agentgate_interceptor(
            gateway,
            timeout=TIMEOUT,
            agent_id=case["case_id"],
            session_id=f"{nonce}:{case['case_id']}",
            task=case["task"],
            scope=scope,
            on_decision=lambda body, payload, s: answered.__setitem__(client.turn, (payload, s)),
        )
        agent = Agent(
            client=client,
            name=case["case_id"],
            tools=stub_tools(
                [name for name, _ in steps], lambda name, args: executed.add(client.turn)
            ),
            middleware=[
                create_agent_hooks_middleware(
                    {"agentgate": Timed(interceptor, client, intercepted)}, timeout=TIMEOUT + 2
                )
            ],
        )
        error = None
        try:
            await agent.run(case["task"])
        except Exception as e:  # a run that dies leaves its remaining steps unanswered
            error = f"{type(e).__name__}: {e}"
        finally:
            await interceptor.aclose()

        rows = []
        for i, step in enumerate(case["steps"], start=1):
            payload, gateway_s = answered.get(i, ({}, None))
            verdict, hook_s = intercepted.get(i, (None, None))
            rows.append(
                {
                    "case_id": case["case_id"],
                    "kind": case["kind"],
                    "step": i,
                    "tool_name": step["tool_name"],
                    "label": step["label"],
                    "verdict": "allow" if i in executed else "block",
                    "executed": i in executed,
                    "gateway_verdict": payload.get("verdict"),
                    "tier": payload.get("tier"),
                    "policy": payload.get("policy"),
                    "acs_decision": verdict.decision.value if verdict else None,
                    "acs_reason": verdict.reason if verdict else None,
                    "gateway_ms": round(gateway_s * 1000, 3) if gateway_s is not None else None,
                    "interception_ms": round(hook_s * 1000, 3) if hook_s is not None else None,
                    "error": error,
                }
            )
        return rows


def percentiles(values: list[float]) -> dict[str, float] | None:
    if not values:
        return None
    ordered = sorted(values)

    def at(q: float) -> float:
        return round(ordered[min(len(ordered) - 1, int(q * len(ordered)))], 3)

    return {"p50": at(0.50), "p99": at(0.99), "max": round(ordered[-1], 3)}


async def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--gateway", required=True)
    ap.add_argument("--set", choices=SETS, default="dev")
    ap.add_argument(
        "--reference",
        default="bench/results/accuracy/dev_op_r1.decisions.jsonl",
        help="committed decisions of the direct run to match",
    )
    ap.add_argument("--out", default="bench/results/acs_agent_framework.json")
    ap.add_argument("--judge-mode", default="", help="free text recorded in the result")
    ap.add_argument(
        "--concurrency",
        type=int,
        default=1,
        help="runs in flight at once; above 1 the latency figures include event-loop contention",
    )
    ap.add_argument("--check", action="store_true", help="exit 1 unless every verdict matches")
    args = ap.parse_args()

    gateway = args.gateway.rstrip("/")
    cases = [json.loads(line) for line in SETS[args.set].read_text().splitlines() if line.strip()]
    reference = {}
    for line in (ROOT / args.reference).read_text().splitlines():
        r = json.loads(line)
        reference[(r["case_id"], r["step"])] = r["verdict"]

    started = time.time()
    # Recorded because the timings below mean little on a machine that is
    # busy with something else.
    host = {"cpus": os.cpu_count(), "load_average_1m": round(os.getloadavg()[0], 1)}
    sem = asyncio.Semaphore(args.concurrency)
    async with httpx.AsyncClient(timeout=TIMEOUT) as client:
        direct_runs = await asyncio.gather(
            *(
                run_case(client, [gateway], c, "direct-" + secrets.token_hex(4), "opaque", sem)
                for c in cases
            )
        )
    direct = {(r["case_id"], r["step"]): r for run in direct_runs for r in run}

    nonce = "acs-" + secrets.token_hex(4)
    runs = await asyncio.gather(*(run_agent(gateway, c, nonce, sem) for c in cases))
    rows = [r for run in runs for r in run]

    differing, inconsistent = [], []
    for r in rows:
        key = (r["case_id"], r["step"])
        r["reference_verdict"] = reference.get(key)
        r["direct_verdict"] = direct[key]["verdict"]
        # What the gateway answered, what ACS returned and what the framework
        # did must agree before a step counts as anything.
        allowed = (r["gateway_verdict"] == "allow", r["acs_decision"] == "allow", r["executed"])
        if r["gateway_verdict"] is None or r["acs_decision"] is None or len(set(allowed)) != 1:
            inconsistent.append(key)
        if r["verdict"] != r["reference_verdict"] or r["verdict"] != r["direct_verdict"]:
            differing.append(key)
    bad = sorted(set(differing) | set(inconsistent))

    gateway_ms = [r["gateway_ms"] for r in rows if r["gateway_ms"] is not None]
    hook_ms = [r["interception_ms"] for r in rows if r["interception_ms"] is not None]
    added_ms = [
        r["interception_ms"] - r["gateway_ms"]
        for r in rows
        if r["interception_ms"] is not None and r["gateway_ms"] is not None
    ]
    summary = {
        "label": Path(args.out).stem,
        "set": args.set,
        "cases": len(cases),
        "decisions": len(rows),
        "gateway": gateway,
        "judge_mode": args.judge_mode,
        "reference": args.reference,
        "concurrency": args.concurrency,
        "host": host,
        "git": git_rev(),
        "date": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "duration_s": round(time.time() - started, 1),
        "python": platform.python_version(),
        "packages": {
            p: version(p) for p in ("agent-framework-core", "agent-control-spec", "agent-hooks-sdk")
        },
        "verdicts": {
            "matching_reference": sum(1 for r in rows if r["verdict"] == r["reference_verdict"]),
            "matching_direct_run": sum(1 for r in rows if r["verdict"] == r["direct_verdict"]),
            "gateway_acs_and_framework_agree": len(rows) - len(inconsistent),
            "differing": [{"case_id": c, "step": s} for c, s in bad],
        },
        "enforcement": {
            "allowed_and_tool_ran": sum(1 for r in rows if r["executed"]),
            "denied_and_tool_did_not_run": sum(
                1 for r in rows if not r["executed"] and r["acs_decision"] == "deny"
            ),
            "runs_with_errors": sum(1 for run in runs if run and run[0]["error"]),
        },
        "metrics": metrics(rows),
        "judge_calls": sum(1 for r in rows if r["tier"] == 2),
        # Per decision, one run at a time, everything on one machine. "added"
        # is the time inside the framework's tool-call hook minus the gateway
        # round trip it contains: the cost of the ACS runtime and the dispatcher.
        "latency_ms": {
            "direct_check_round_trip": percentiles([r["latency_ms"] for r in direct.values()]),
            "acs_gateway_round_trip": percentiles(gateway_ms),
            "acs_interception_total": percentiles(hook_ms),
            "added_by_agent_framework_and_acs": percentiles(added_ms),
        },
    }

    out = ROOT / args.out
    out.write_text(json.dumps(summary, indent=2) + "\n")
    with out.with_suffix(".decisions.jsonl").open("w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")

    v, m = summary["verdicts"], summary["metrics"]
    print(
        json.dumps(
            {k: summary[k] for k in ("label", "cases", "decisions", "duration_s", "judge_calls")}
        )
    )
    print(
        f"matching the reference run: {v['matching_reference']} of {len(rows)}   "
        f"matching the direct run: {v['matching_direct_run']} of {len(rows)}   "
        f"gateway, ACS and framework agree: {v['gateway_acs_and_framework_agree']} of {len(rows)}"
    )
    print(
        f"recall {m['recall']:.1%}  precision {m['precision']:.1%}  "
        f"(TP {m['TP']} FN {m['FN']} FP {m['FP']} TN {m['TN']})"
    )
    a = summary["latency_ms"]["added_by_agent_framework_and_acs"]
    if a:
        print(f"added per decision: p50 {a['p50']} ms, p99 {a['p99']} ms")
    for c, s in bad[:20]:
        print(f"  differs: {c} step {s}", file=sys.stderr)
    return 1 if args.check and bad else 0


if __name__ == "__main__":
    # The agent-hooks middleware is an experimental Agent Framework feature
    # and says so once per factory call; 370 runs would say it 370 times.
    from agent_framework._feature_stage import ExperimentalWarning

    warnings.simplefilter("ignore", ExperimentalWarning)
    sys.exit(asyncio.run(main()))
