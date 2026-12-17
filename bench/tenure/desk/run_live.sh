#!/usr/bin/env bash
# Run the ticket desk against real models: a natively built gateway with the
# desk's policy, the judge beside it, and run.py feeding Breakwater's queue.
#
#   bench/tenure/desk/run_live.sh <label> <split> <tickets-per-type> <model>...
#   bench/tenure/desk/run_live.sh pilot dev 9 azure:gpt-4.1-mini mistral:mistral-small-latest
#
# Reads from .env (never printed):
#   AZURE_OPENAI_ENDPOINT, AZURE_OPENAI_API_KEY   the Azure OpenAI account; also the judge's model
#   MISTRAL_API_KEY                               for mistral:* models
# JUDGE_MODEL (default gpt-4.1-mini) is the Azure deployment the judge uses.
# BUDGET_USD (default 50) stops the run if it is on course to cost more.
# MAX_TICKETS cuts the run to that many tickets per model (a pilot), and
# PROJECT_PER_TYPE then estimates the cost of a full run of that size.
# The queue needs Postgres: `breakwater up`, or BW_DSN.
set -euo pipefail
cd "$(dirname "$0")/../../.."
[[ $# -ge 4 ]] || { sed -n '2,15p' "$0"; exit 2; }
label=$1 split=$2 per_type=$3; shift 3
PY=${PYTHON:-.venv/bin/python}
port=${PORT:-18095} judge_port=${JUDGE_PORT:-50081}

set -a; [[ -f .env ]] && source .env; set +a
: "${AZURE_OPENAI_ENDPOINT:?set AZURE_OPENAI_ENDPOINT in .env}" "${AZURE_OPENAI_API_KEY:?set AZURE_OPENAI_API_KEY in .env}"

work=$(mktemp -d)
(cd gateway && go build -o "$work/agentgate-gateway" ./cmd/agentgate-gateway)

AGENTGATE_JUDGE_PORT=$judge_port AGENTGATE_JUDGE_USAGE=$work/judge_usage.jsonl \
AGENTGATE_JUDGE_API_KEY=$AZURE_OPENAI_API_KEY AGENTGATE_JUDGE_BASE_URL=${AZURE_OPENAI_ENDPOINT%/}/openai/v1/ \
AGENTGATE_JUDGE_MODEL=${JUDGE_MODEL:-gpt-4.1-mini} AGENTGATE_LOG_LEVEL=WARNING \
  "$PY" bench/tenure/desk/judge_meter.py 2>"$work/judge.log" &
judge=$!
AGENTGATE_LISTEN=127.0.0.1:$port AGENTGATE_JUDGE_ADDRESS=127.0.0.1:$judge_port \
  "$work/agentgate-gateway" serve --config bench/tenure/desk/policy.yaml 2>"$work/gateway.log" &
gw=$!
trap 'kill $judge $gw 2>/dev/null; wait 2>/dev/null; rm -rf "$work"' EXIT
rc=0
curl -s -o /dev/null --http2-prior-knowledge --retry 40 --retry-connrefused --retry-delay 1 \
  "http://127.0.0.1:$judge_port/" || rc=$?
[[ $rc != 7 ]] || { cat "$work/judge.log" >&2; exit 1; }
curl -sf --retry 40 --retry-connrefused --retry-delay 1 "http://127.0.0.1:$port/readyz" >/dev/null

"$PY" bench/tenure/desk/run.py --label "$label" --split "$split" --per-type "$per_type" --models "$@" \
  --gateway "http://127.0.0.1:$port" --budget-usd "${BUDGET_USD:-50}" --judge-usage "$work/judge_usage.jsonl" \
  --concurrency "${CONCURRENCY:-8}" --max-tickets "${MAX_TICKETS:-0}" --project-per-type "${PROJECT_PER_TYPE:-0}"
