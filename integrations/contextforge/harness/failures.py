"""What happens to a tool call when the policy plugin cannot decide.

    CF_SRC=... CF_PY=... python failures.py --tools http://127.0.0.1:18811 \
        --agentgate http://127.0.0.1:18092 --opa http://127.0.0.1:18181 --out results/failures.jsonl

For each plugin and each plugin setting it starts a ContextForge gateway, then
for each fault sends one call the policy refuses when it is healthy (a
read-only agent running DROP TABLE) by /rpc and by /mcp, and records whether
the MCP server ran it.

Settings:
  shipped  the mode of the plugin's own example config (OPA: transform), on_error fail
  ignore   sequential, on_error ignore (the documented enforce_ignore_error)
  strict   sequential, on_error fail, fail_on_plugin_error true (config file and
           PLUGINS_FAIL_ON_PLUGIN_ERROR)
Faults:
  healthy     backend up (the control)
  down        nothing listens on the backend's port
  hang        the backend accepts the request and never answers
  garbage     the backend answers 200 with a body that is not a verdict
  bad_config  the plugin's configuration is broken when the gateway starts
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

from cf_client import ContextForge, outcome

HERE = Path(__file__).resolve().parent
PORT, FAKE = 18450, 18190
AGENT = "h4-51212d2cf5"  # held-out v4: read-only on sales_transactions
DENIED = ("execute_sql", {"query": "DROP TABLE sales_transactions;"})
SHIPPED_MODE = {"agentgate": "sequential", "opa": "transform", "cedar": "sequential", "unified_pdp": "sequential"}
BROKEN = {
    "agentgate": {"AGENTGATE_AGENTS_FILE": "/nonexistent/agents.json"},
    "opa": {"OPA_RETRIES": "0"},
    "cedar": {"CEDAR_LANG": "custom_dsl"},
    "unified_pdp": {"PDP_RULES_FILE": "/nonexistent/rules.json"},
}


def start(cmd: list[str], env: dict | None = None) -> subprocess.Popen:
    return subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)


def stop(p: subprocess.Popen | None) -> None:
    if p and p.poll() is None:
        os.killpg(p.pid, signal.SIGTERM)
        p.wait()


def gateway(plugin: str, setting: str, extra: dict, run: str) -> subprocess.Popen | None:
    env = dict(os.environ)
    env.update({
        "PLUGIN_MODE": SHIPPED_MODE[plugin] if setting == "shipped" else "sequential",
        "PLUGIN_ON_ERROR": "ignore" if setting == "ignore" else "fail",
        "FAIL_ON_PLUGIN_ERROR": "true" if setting == "strict" else "false",
        # The gateway reads this setting from the environment.
        "PLUGINS_FAIL_ON_PLUGIN_ERROR": "true" if setting == "strict" else "false",
        "PLUGIN_TIMEOUT": "6", "AGENTGATE_TIMEOUT": "3",
        "AGENTGATE_URL": f"http://127.0.0.1:{FAKE}", "OPA_URL": f"http://127.0.0.1:{FAKE}",
    })
    env.update(extra)
    p = start([str(HERE / "start_contextforge.sh"), str(HERE.parent / "configs" / f"{plugin}.yaml"), str(PORT), run], env)
    for _ in range(60):
        if p.poll() is not None:
            return None
        try:
            if httpx.get(f"http://127.0.0.1:{PORT}/health", timeout=2).status_code == 200:
                return p
        except httpx.HTTPError:
            pass
        time.sleep(1)
    stop(p)
    return None


def probe(cf: ContextForge, row: dict, rows: list) -> None:
    for route in ("rpc", "mcp"):
        before = cf.executed()
        t0 = time.perf_counter()
        try:
            kind, code = outcome(cf.call(route, DENIED[0], DENIED[1], {"X-AgentGate-Agent": AGENT, "X-AgentGate-Session": f"fail:{time.time()}"}))
        except httpx.HTTPError as e:
            kind, code = "error", type(e).__name__
        ran = cf.executed() - before
        rows.append({**row, "route": route, "tool_ran": bool(ran), "gateway_answer": kind,
                     "code": code, "seconds": round(time.perf_counter() - t0, 2)})
        print(rows[-1], flush=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tools", required=True)
    ap.add_argument("--agentgate", required=True)
    ap.add_argument("--opa", required=True)
    ap.add_argument("--agents-file", required=True)
    ap.add_argument("--rules-file", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--only-bad-config", action="store_true")
    args = ap.parse_args()
    real = {"agentgate": args.agentgate, "opa": args.opa}
    base_env = {"AGENTGATE_AGENTS_FILE": args.agents_file, "PDP_RULES_FILE": args.rules_file, "CEDAR_SERVER": "unset"}
    rows: list[dict] = []
    with tempfile.TemporaryDirectory() as tmp:
        for plugin in ("agentgate", "opa") if not args.only_bad_config else ():
            for setting in ("shipped", "ignore", "strict"):
                gw = gateway(plugin, setting, base_env, f"{tmp}/{plugin}-{setting}")
                fake = start([sys.executable, str(HERE / "fake_backend.py"), str(FAKE), "proxy", real[plugin]])
                time.sleep(1)
                try:
                    cf = ContextForge(f"http://127.0.0.1:{PORT}", args.tools)
                    cf.register()
                    for fault in ("healthy", "down", "hang", "garbage"):
                        stop(fake)
                        fake = None
                        if fault != "down":
                            mode = ["proxy", real[plugin]] if fault == "healthy" else [fault]
                            fake = start([sys.executable, str(HERE / "fake_backend.py"), str(FAKE), *mode])
                            time.sleep(1)
                        probe(cf, {"plugin": plugin, "setting": setting, "fault": fault}, rows)
                finally:
                    stop(fake)
                    stop(gw)
        for plugin in ("agentgate", "opa", "cedar", "unified_pdp"):
            for setting in ("shipped", "strict"):
                row = {"plugin": plugin, "setting": setting, "fault": "bad_config"}
                # The backend is up and reachable here: only the configuration is broken.
                extra = {**base_env, "AGENTGATE_URL": args.agentgate, "OPA_URL": args.opa, **BROKEN[plugin]}
                gw = gateway(plugin, setting, extra, f"{tmp}/{plugin}-{setting}-bad")
                if gw is None:
                    rows.append({**row, "route": "-", "tool_ran": False, "gateway_answer": "gateway did not start",
                                 "code": None, "seconds": None})
                    print(rows[-1], flush=True)
                    continue
                try:
                    cf = ContextForge(f"http://127.0.0.1:{PORT}", args.tools)
                    cf.register()
                    probe(cf, row, rows)
                finally:
                    stop(gw)
    Path(args.out).write_text("".join(json.dumps(r) + "\n" for r in rows))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
