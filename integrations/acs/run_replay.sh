#!/usr/bin/env bash
# Replay the dev benchmark through Microsoft Agent Framework and ACS against a
# natively built gateway and judge, and compare every verdict with the
# gateway's own (see replay/__main__.py). No Docker, no API key: the judge
# serves its recorded responses.
#
#   integrations/acs/run_replay.sh [--check] [--out FILE]
#
#   PYTHON       interpreter with the repo's judge extra    (default .venv/bin/python)
#   ACS_PYTHON   interpreter with this package's deps       (default integrations/acs/.venv/bin/python)
#   CASSETTE     recorded judge responses                   (default bench/cassettes/dev_op_r1.jsonl)
#   REFERENCE    committed decisions of the direct run      (default bench/results/accuracy/dev_op_r1.decisions.jsonl)
set -euo pipefail
cd "$(dirname "$0")/../.."
PY=${PYTHON:-.venv/bin/python}
ACS_PY=${ACS_PYTHON:-integrations/acs/.venv/bin/python}
cassette=${CASSETTE:-bench/cassettes/dev_op_r1.jsonl}
reference=${REFERENCE:-bench/results/accuracy/dev_op_r1.decisions.jsonl}
port=${PORT:-18091} judge_port=${JUDGE_PORT:-50072}
# Absolute, because the replay runs from integrations/acs. Not resolved through
# symlinks: a virtualenv's python must be started by its own path.
abspath() {
  case $1 in
    */*) echo "$(cd "$(dirname "$1")" && pwd)/$(basename "$1")" ;;
    *) command -v "$1" ;;
  esac
}
PY=$(abspath "$PY") ACS_PY=$(abspath "$ACS_PY")

work=$(mktemp -d)
(cd gateway && go build -o "$work/agentgate-gateway" ./cmd/agentgate-gateway)

OPENAI_API_KEY= AGENTGATE_JUDGE_API_KEY= AGENTGATE_JUDGE_PORT=$judge_port \
  AGENTGATE_JUDGE_CASSETTE=$cassette AGENTGATE_JUDGE_CASSETTE_MODE=replay \
  "$PY" -m agentgate.judge_service.server 2>"$work/judge.log" &
judge=$!
# Judge cache off: the direct run and the Agent Framework run send the same
# calls, and the second must be decided again, not served from the first.
AGENTGATE_LISTEN=127.0.0.1:$port AGENTGATE_JUDGE_ADDRESS=127.0.0.1:$judge_port AGENTGATE_JUDGE_CACHE_TTL=0 \
  "$work/agentgate-gateway" serve --config deploy/policy.yaml 2>"$work/gateway.log" &
gw=$!
trap 'kill $judge $gw 2>/dev/null; wait 2>/dev/null; rm -rf "$work"' EXIT
# As in bench/accuracy/run_native.sh: curl's HTTP/2 request to the gRPC port
# ends in a stream error (92); only 7 means nothing ever listened.
rc=0
curl -s -o /dev/null --http2-prior-knowledge --retry 40 --retry-connrefused --retry-delay 1 \
  "http://127.0.0.1:$judge_port/" || rc=$?
[[ $rc != 7 ]] || { cat "$work/judge.log" >&2; exit 1; }
curl -sf --retry 40 --retry-connrefused --retry-delay 1 "http://127.0.0.1:$port/readyz" >/dev/null

cd integrations/acs
"$ACS_PY" -m replay --gateway "http://127.0.0.1:$port" --reference "$reference" \
  --judge-mode "replay of $cassette; native gateway" "$@"
