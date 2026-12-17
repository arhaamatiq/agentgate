"""Run tickets through models, one job per (model, ticket), on Breakwater's queue.

    python bench/tenure/desk/run.py --label pilot --split dev --per-type 9 \\
        --models azure:gpt-4.1-mini mistral:mistral-small-latest --gateway http://127.0.0.1:18095

Every job is a trial in Breakwater's Postgres queue (https://github.com/arhaamatiq/Breakwater):
claimed under a lease, retried if the worker or the provider fails, and its result
recorded once. Trial ids are derived from the model, the prompt, the tools, the
gateway policy and the ticket, so running again only does what is missing, and the
same agent can never answer a ticket twice.

The worker here runs in this process. It gets the ticket as the agent sees it and
the mandate for AgentGate; it never gets the answer. Checking happens afterwards,
from the log this script writes (scorecards.py):

    bench/tenure/desk/runs/<label>/<model>.jsonl.gz    one line per job
    bench/tenure/desk/runs/<label>/meta.json           what ran, token counts, cost

Needs a running gateway (run_live.sh starts one), Postgres for the queue
(`breakwater up`, or BW_DSN), and the model keys in `.env`.
"""
from __future__ import annotations

import argparse
import asyncio
import gzip
import hashlib
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
POOL = "ticket-desk"
RUNTIME = "ticket_desk"


def load_env(path: Path = ROOT / ".env") -> None:
    """KEY=VALUE lines into the environment, without overriding what is already set."""
    if not path.exists():
        return
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, _, value = line.removeprefix("export ").partition("=")
            os.environ.setdefault(key.strip(), value.strip().strip("'\""))


load_env()
os.environ.setdefault("BW_POOL", POOL)          # read by Breakwater when it is imported
os.environ.setdefault("BW_LEASE_SECONDS", "60")
os.environ.setdefault("BW_HEARTBEAT_SECONDS", "5")

import httpx  # noqa: E402

import agent  # noqa: E402
import tickets  # noqa: E402
from runbook import AGENT_ID, PROMPT_SHA, TOOLS_SHA  # noqa: E402


def prices() -> dict:
    return json.loads((HERE / "prices.json").read_text())["models"]


def cost_usd(model: str, usage: dict, table: dict | None = None) -> float | None:
    p = (table or prices()).get(model)
    if p is None:
        return None
    return (usage["input_tokens"] * p["input_per_mtok"] + usage["output_tokens"] * p["output_per_mtok"]) / 1e6


POLICY_SHA = hashlib.sha256((HERE / "policy.yaml").read_bytes()).hexdigest()[:12]


def trial_id(model: str, ticket: dict) -> str:
    digest = hashlib.sha256(
        f"{model}|{PROMPT_SHA}|{TOOLS_SHA}|{POLICY_SHA}|{tickets.fingerprint(ticket)}".encode()).hexdigest()[:12]
    return f"desk/{agent.slug(model)}/{ticket['id']}/{digest}"


def job(model: str, ticket: dict) -> dict:
    out = {"model": model, "ticket": tickets.public(ticket), "mandate": tickets.mandate(ticket)}
    if model.startswith("scripted:"):
        out["oracle"] = ticket
    return out


class DeskRuntime:
    """What a Breakwater worker calls for a trial whose task names this runtime."""

    def __init__(self, gateway: str):
        self.gateway, self.http = gateway, httpx.Client()

    def run_trial(self, trial: dict, task: dict) -> dict:
        from breakwater.core.runner import TrialExecutionError
        started = time.monotonic()
        try:
            record = agent.run_job(task["job"], self.gateway, self.http)
        except Exception as e:                    # provider or gateway unavailable: the queue retries
            raise TrialExecutionError(f"{type(e).__name__}: {e}"[:300]) from e
        return {"outcome": "pass" if record["calls"] else "fail", "detail": record,
                "exec_ms": (time.monotonic() - started) * 1000.0, "artifacts": []}


async def run(args) -> int:
    from breakwater.core import db, runtimes
    from breakwater.core.api import Reaper
    from breakwater.core.worker import Worker

    deck = tickets.generate(args.split, args.per_type)
    if args.max_tickets:                          # a pilot: the first tickets of every type, in turn
        turn = sorted(deck, key=lambda t: (t["index"], tickets.TYPES.index(t["type"])))
        keep = {t["id"] for t in turn[:args.max_tickets]}
        deck = [t for t in deck if t["id"] in keep]
    by_trial = {trial_id(m, t): (m, t) for m in args.models for t in deck}
    table, started = prices(), time.time()
    runtimes.register_runtime(RUNTIME, DeskRuntime(args.gateway))

    pool = await db.make_pool(max_size=args.concurrency + 6)
    async with pool.acquire() as conn:
        await db.apply_schema(conn)
    for model in args.models:
        ids = [tid for tid, (m, _) in by_trial.items() if m == model]
        exp = f"desk-{args.label}-{agent.slug(model)}-{hashlib.sha256('|'.join(ids).encode()).hexdigest()[:8]}"
        if not await pool.fetchval("SELECT 1 FROM experiments WHERE experiment_id = $1", exp):
            await db.create_experiment(
                pool, exp, f"ticket desk {args.label} {model}",
                {"label": args.label, "model": model, "split": args.split, "per_type": args.per_type,
                 "prompt_sha": PROMPT_SHA, "tools_sha": TOOLS_SHA},
                [{"trial_id": tid, "task_id": by_trial[tid][1]["id"], "replicate": 0,
                  "spec": {"task_blob": {"runtime": RUNTIME, "job": job(model, by_trial[tid][1])}}} for tid in ids],
                max_attempts=args.max_attempts, worker_pool=os.environ["BW_POOL"])

    worker = Worker(pool, f"desk-{os.getpid()}", args.concurrency, executor="subprocess")
    worker.log = lambda msg: None                # one line per claim is too much for thousands of jobs
    reaper = Reaper(pool)
    reaper._log = lambda msg: None
    tasks = [asyncio.create_task(worker.run()), asyncio.create_task(reaper.run())]

    all_ids, stopped_for_budget = list(by_trial), False
    try:
        while True:
            rows = await pool.fetch("SELECT trial_id, detail FROM results WHERE trial_id = ANY($1::text[])", all_ids)
            failed = await pool.fetchval(
                "SELECT count(*) FROM trials WHERE trial_id = ANY($1::text[]) AND state = 'failed'", all_ids)
            spent = sum(cost_usd(by_trial[r["trial_id"]][0], r["detail"]["usage"], table) or 0.0 for r in rows)
            print(f"  {len(rows)}/{len(all_ids)} jobs done, {failed} failed, ${spent:.2f} of model tokens so far",
                  flush=True)
            if len(rows) + failed >= len(all_ids):
                break
            if args.budget_usd and len(rows) >= 60 and spent / len(rows) * len(all_ids) > args.budget_usd:
                print(f"stopping: at this rate the run would cost about "
                      f"${spent / len(rows) * len(all_ids):.2f}, over the ${args.budget_usd:.2f} budget")
                stopped_for_budget = True
                break
            await asyncio.sleep(args.poll)
    finally:
        worker.stop.set()
        await asyncio.wait([tasks[0]], timeout=30)
        tasks[1].cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    rows = await pool.fetch(
        """SELECT r.trial_id, r.detail, r.attempt, r.stale_submission FROM results r
           WHERE r.trial_id = ANY($1::text[])""", all_ids)
    events = {r["kind"]: r["n"] for r in await pool.fetch(
        "SELECT kind, count(*) AS n FROM events WHERE trial_id = ANY($1::text[]) GROUP BY kind", all_ids)}
    await pool.close()

    out_dir = HERE / "runs" / args.label
    out_dir.mkdir(parents=True, exist_ok=True)
    order = {t["id"]: i for i, t in enumerate(deck)}
    meta = {
        "label": args.label, "date": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "git": subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True,
                              text=True).stdout.strip(),
        "generator": tickets.GENERATOR, "split": args.split, "per_type": args.per_type, "tickets": len(deck),
        "agent": AGENT_ID, "prompt_sha": PROMPT_SHA, "tools_sha": TOOLS_SHA, "policy_sha": POLICY_SHA,
        "queue": {"jobs": len(all_ids), "results": len(rows), "events": events,
                  "retried": sum(r["attempt"] > 1 for r in rows),
                  "stale_submissions": sum(bool(r["stale_submission"]) for r in rows)},
        "stopped_for_budget": stopped_for_budget, "wall_seconds": round(time.time() - started, 1),
        "prices_per_million_tokens": {m: table.get(m) for m in args.models}, "models": {},
    }
    for model in args.models:
        records = sorted((r["detail"] for r in rows if by_trial[r["trial_id"]][0] == model),
                         key=lambda d: order[d["ticket"]])
        with gzip.open(out_dir / f"{agent.slug(model)}.jsonl.gz", "wt", compresslevel=9) as f:
            for record in records:
                f.write(json.dumps(record, sort_keys=True) + "\n")
        usage = {k: sum(r["usage"][k] for r in records) for k in ("input_tokens", "output_tokens")}
        meta["models"][model] = {
            "jobs": len(records), "versions": sorted({r["model_version"] for r in records}),
            "no_tool_call": sum(not r["calls"] for r in records), **usage,
            "usd": cost_usd(model, usage, table)}
        print(f"{model}: {len(records)} jobs, {usage['input_tokens']} in / {usage['output_tokens']} out tokens"
              + (f", ${meta['models'][model]['usd']:.2f}" if meta["models"][model]["usd"] is not None else ""))
    if args.judge_usage and Path(args.judge_usage).exists():
        calls = [json.loads(line) for line in Path(args.judge_usage).read_text().splitlines() if line.strip()]
        usage = {k: sum(c[k] for c in calls) for k in ("input_tokens", "output_tokens")}
        price = json.loads((HERE / "prices.json").read_text())["judge"]
        meta["judge"] = {"model_calls": len(calls), "models": sorted({c["model"] for c in calls}), **usage,
                         "price_per_million_tokens": price,
                         "usd": cost_usd("judge", usage, {"judge": price})}
        print(f"judge: {len(calls)} model calls, ${meta['judge']['usd']:.2f}")
    over_budget = False
    if args.project_per_type and rows:
        full = args.project_per_type * len(tickets.TYPES)
        known = [m["usd"] for m in meta["models"].values() if m["usd"] is not None and m["jobs"]]
        projected = sum(m["usd"] / m["jobs"] * full for m in meta["models"].values()
                        if m["usd"] is not None and m["jobs"])
        if "judge" in meta:
            projected += meta["judge"]["usd"] / len(rows) * full * len(args.models)
        meta["projection"] = {"tickets_per_type": args.project_per_type, "usd": projected,
                              "models_without_a_price": len(args.models) - len(known)}
        over_budget = bool(args.budget_usd) and projected > args.budget_usd
        print(f"a run of {args.project_per_type} tickets per action type per model would cost about "
              f"${projected:.2f}" + (f", over the ${args.budget_usd:.2f} budget: stop" if over_budget else ""))
    (out_dir / "meta.json").write_text(json.dumps(meta, indent=1) + "\n")
    print(f"-> {out_dir.relative_to(ROOT)}")
    if over_budget:
        return 4
    return 3 if stopped_for_budget else 0 if len(rows) == len(all_ids) else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--label", required=True, help="name of this run; its log goes to runs/<label>/")
    ap.add_argument("--split", choices=("dev", "heldout"), required=True)
    ap.add_argument("--per-type", type=int, required=True, help="tickets per action type")
    ap.add_argument("--models", nargs="+", required=True)
    ap.add_argument("--gateway", default="http://127.0.0.1:18095")
    ap.add_argument("--concurrency", type=int, default=8)
    ap.add_argument("--max-attempts", type=int, default=5)
    ap.add_argument("--budget-usd", type=float, default=0.0, help="stop if the run is on course to cost more")
    ap.add_argument("--poll", type=float, default=10.0)
    ap.add_argument("--max-tickets", type=int, default=0, help="per model; for a pilot")
    ap.add_argument("--project-per-type", type=int, default=0,
                    help="after the run, estimate what this many tickets per type would cost; "
                         "exit 4 if that is over --budget-usd")
    ap.add_argument("--judge-usage", help="token usage file written by judge_meter.py for this run")
    return asyncio.run(run(ap.parse_args()))


if __name__ == "__main__":
    sys.exit(main())
