#!/usr/bin/env python3
"""Smoke-test a deployed AgentGate Cloud from the outside.

    deploy/azure/smoke.py https://agentgate-cloud.<...>.azurecontainerapps.io

Everything goes through the public URL, the way a browser does: the web app
loads, the management API answers, the node is online with its decision feed
on, the history holds allowed and blocked decisions made by the demo agents,
the judge's model has decided some of them, and new decisions arrive over the
live stream. The first checks wait out a
cold start (the apps scale to zero when unused).

Writes bench/results/azure/smoke.json. Exit status 1 if any check fails.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PATIENCE = 180  # seconds a check may take while replicas start


def get(url: str, timeout: float = 20) -> tuple[int, bytes]:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def wait_for(what: str, probe) -> tuple[bool, str, float]:
    """Run probe() until it returns a detail string, or patience runs out."""
    started, last = time.time(), "no answer"
    while time.time() - started < PATIENCE:
        try:
            ok, last = probe()
            if ok:
                return True, last, round(time.time() - started, 1)
        except Exception as e:  # not up yet
            last = f"{type(e).__name__}: {e}"
        time.sleep(3)
    return False, last, round(time.time() - started, 1)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("url", help="public address of the deployment")
    ap.add_argument("--out", default=str(ROOT / "bench/results/azure/smoke.json"))
    args = ap.parse_args()
    base = args.url.rstrip("/")
    api = base + "/api/v1"
    checks: list[dict] = []

    def check(name: str, probe) -> bool:
        ok, detail, seconds = wait_for(name, probe)
        checks.append({"check": name, "ok": ok, "detail": detail, "seconds": seconds})
        print(f"{'ok  ' if ok else 'FAIL'}  {name}: {detail} ({seconds}s)")
        return ok

    def web():
        status, body = get(base + "/")
        return status == 200 and b"<div id=\"root\"" in body, f"HTTP {status}, {len(body)} bytes"

    def meta():
        status, body = get(api + "/meta")
        m = json.loads(body)
        return status == 200 and m["auth"] == "token", f"version {m['version']}, store {m['store']}, auth {m['auth']}"

    def writes_need_the_token():
        req = urllib.request.Request(api + "/projects", data=b'{"name":"smoke"}', method="POST",
                                     headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=20)
            return False, "a write without a token was accepted"
        except urllib.error.HTTPError as e:
            return e.code == 401, f"HTTP {e.code}"

    def node():
        nodes = json.loads(get(api + "/nodes")[1])["nodes"]
        states = [f"{n['name']}: {n['status']}, feed {n['feed']}" for n in nodes]
        return bool(nodes) and all(n["status"] == "online" and n["feed"] == "enabled" for n in nodes), "; ".join(states)

    def history():
        d = json.loads(get(api + "/activity?limit=500")[1])["decisions"]
        allow = sum(1 for x in d if x["verdict"] == "allow")
        return allow > 0 and len(d) - allow > 0, f"{len(d)} decisions, {allow} allowed, {len(d) - allow} blocked"

    def judge():
        # A call the rules cannot settle goes to the judge; with no model, or a model that fails, the
        # gateway blocks it fail-closed instead. So one judged decision shows the model answering.
        d = json.loads(get(api + "/activity?limit=500")[1])["decisions"]
        judged = sum(1 for x in d if x["tier"] == 2 and not x["fail_closed"])
        closed = sum(1 for x in d if x["fail_closed"])
        return judged > 0, f"{judged} of {len(d)} decided by the judge's model, {closed} fail-closed"

    def stream():
        seen, started = 0, time.time()
        with urllib.request.urlopen(api + "/activity/stream", timeout=30) as r:
            for raw in r:
                if raw.startswith(b"event: decision"):
                    seen += 1
                if seen >= 3 or time.time() - started > 60:
                    break
        return seen >= 3, f"{seen} decisions in {time.time() - started:.0f}s over SSE"

    results = [check(name, probe) for name, probe in [
        ("web app is served", web), ("management API answers", meta),
        ("a write without the admin token is refused", writes_need_the_token),
        ("node is online with the decision feed on", node),
        ("history has allowed and blocked decisions", history),
        ("the judge's model decides what the rules cannot", judge),
        ("new decisions arrive on the live stream", stream)]]

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({
        "url": base, "date": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "passed": sum(results), "checks": checks}, indent=2) + "\n")
    print(f"{sum(results)} of {len(results)} checks passed -> {out}")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
