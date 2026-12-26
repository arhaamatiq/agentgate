#!/usr/bin/env bash
# Replay AgentGate's five benchmark sets through a live, unmodified ContextForge
# gateway by four routes, and compare every verdict with the recorded direct
# run. No Docker, no API key: the judge serves its recorded responses.
#
#   CF_SRC=<ContextForge checkout> CF_PY=<python with mcp-contextforge-gateway> \
#   PYTHON=<python with agentgate-py[judge]> integrations/contextforge/run_replay.sh [--check]
#
# Starts, on 127.0.0.1: the AgentGate judge and gateway, the MCP tool server,
# and ContextForge with the AgentGate plugin. Stops them all on exit.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${CF_SRC:?set CF_SRC}" "${CF_PY:?set CF_PY}"
PY=${PYTHON:-.venv/bin/python}
here=integrations/contextforge
ag_port=${AG_PORT:-18592} judge_port=${JUDGE_PORT:-50173} tool_port=${TOOL_PORT:-18911} cf_port=${CF_PORT:-18544}
work=$(mktemp -d)
pids=()
trap 'kill "${pids[@]}" 2>/dev/null; wait 2>/dev/null; rm -rf "$work"' EXIT

(cd gateway && go build -o "$work/agentgate-gateway" ./cmd/agentgate-gateway)
# The five sets' recorded judge responses in one file. Their keys are digests
# of the prompt and no key appears with two different responses.
cat bench/cassettes/{dev,heldout,heldout_v2,heldout_v3,heldout_v4}_op_r1.jsonl > "$work/cassette.jsonl"
OPENAI_API_KEY= AGENTGATE_JUDGE_API_KEY= AGENTGATE_JUDGE_PORT=$judge_port \
  AGENTGATE_JUDGE_CASSETTE=$work/cassette.jsonl AGENTGATE_JUDGE_CASSETTE_MODE=replay \
  "$PY" -m agentgate.judge_service.server 2>"$work/judge.log" &
pids+=($!)
# Judge cache off, as in the recorded runs: every call is decided afresh.
AGENTGATE_LISTEN=127.0.0.1:$ag_port AGENTGATE_JUDGE_ADDRESS=127.0.0.1:$judge_port AGENTGATE_JUDGE_CACHE_TTL=0 \
  "$work/agentgate-gateway" serve --config deploy/policy.yaml 2>"$work/gateway.log" &
pids+=($!)
"$CF_PY" $here/harness/tool_server.py --port "$tool_port" --log "$work/calls.jsonl" 2>"$work/tools.log" &
pids+=($!)
"$CF_PY" $here/harness/make_agents.py "$work/agents.json" >/dev/null
AGENTGATE_URL=http://127.0.0.1:$ag_port AGENTGATE_AGENTS_FILE=$work/agents.json \
  $here/harness/start_contextforge.sh $here/configs/agentgate.yaml "$cf_port" "$work/cf" >"$work/cf.log" 2>&1 &
pids+=($!)
curl -sf --retry 60 --retry-connrefused --retry-delay 1 "http://127.0.0.1:$ag_port/readyz" >/dev/null
curl -sf --retry 90 --retry-connrefused --retry-delay 1 "http://127.0.0.1:$cf_port/health" >/dev/null
curl -sf --retry 30 --retry-connrefused --retry-delay 1 "http://127.0.0.1:$tool_port/calls" >/dev/null

(cd $here/harness && "$CF_PY" replay.py --contextforge "http://127.0.0.1:$cf_port" --tools "http://127.0.0.1:$tool_port" \
  --plugin agentgate --sets dev,heldout,heldout_v2,heldout_v3,heldout_v4 --routes rpc,rpc_legacy,mcp,server_mcp \
  --out ../results/replay_agentgate.jsonl)
"$CF_PY" $here/check_replay.py "$@"
