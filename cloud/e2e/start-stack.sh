#!/usr/bin/env bash
# The real stack the end-to-end suite drives. Nothing is mocked:
#
#   gateway          127.0.0.1:18080   decision feed on, deploy/policy.yaml, no judge
#   agentgate-cloud  127.0.0.1:18090   in-memory store, serves ../dist, auth open
#   agentgate-cloud  127.0.0.1:18091   the same, but with an admin token (view-only tests)
#
# Both Go binaries are built from ../gateway into a temp dir that is removed on
# exit, together with every process started here.
#
#   npm run build && e2e/start-stack.sh
set -euo pipefail
cd "$(dirname "$0")/.."
cloud_dir=$PWD
root=$(cd .. && pwd)
gateway_port=${GATEWAY_PORT:-18080}
cloud_port=${CLOUD_PORT:-18090}
locked_port=${LOCKED_CLOUD_PORT:-18091}
admin_token=${ADMIN_TOKEN:-e2e-admin-token}

[[ -f $cloud_dir/dist/index.html ]] || { echo "cloud/dist is missing: run 'npm run build' first" >&2; exit 1; }

work=$(mktemp -d)
pids=()
cleanup() {
  trap - EXIT INT TERM
  for pid in ${pids[@]+"${pids[@]}"}; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 0' INT TERM

(cd "$root/gateway" && go build -o "$work/" ./cmd/agentgate-gateway ./cmd/agentgate-cloud)

# A clean environment for the children: nothing from the caller's shell may
# point them at Redis, Kafka, Postgres or a judge. exec, so that $! is the
# server itself and not a subshell in front of it.
run() { exec env -u AGENTGATE_CONFIG -u AGENTGATE_REDIS_URL -u AGENTGATE_KAFKA_BROKERS -u AGENTGATE_JUDGE_ADDRESS \
  -u AGENTGATE_FEED_TOKEN -u AGENTGATE_CLOUD_DB -u AGENTGATE_CLOUD_SEED "$@"; }

# Server logs go to files and are only shown if a server dies, so test output stays readable.
run AGENTGATE_CLOUD_LISTEN="127.0.0.1:$locked_port" AGENTGATE_CLOUD_WEB_DIR="$cloud_dir/dist" \
  AGENTGATE_CLOUD_ADMIN_TOKEN="$admin_token" "$work/agentgate-cloud" serve 2>"$work/cloud-locked.log" &
pids+=($!)
run AGENTGATE_LISTEN="127.0.0.1:$gateway_port" AGENTGATE_DECISION_FEED=true AGENTGATE_MCP_UPSTREAM= \
  "$work/agentgate-gateway" serve --config "$root/deploy/policy.yaml" 2>"$work/gateway.log" &
pids+=($!)
run AGENTGATE_CLOUD_LISTEN="127.0.0.1:$cloud_port" AGENTGATE_CLOUD_WEB_DIR="$cloud_dir/dist" \
  AGENTGATE_CLOUD_ADMIN_TOKEN= "$work/agentgate-cloud" serve 2>"$work/cloud.log" &
pids+=($!)
echo "stack up: gateway :$gateway_port, cloud :$cloud_port, cloud (token) :$locked_port"

# Stay up while every process is alive; if one dies, show why, stop the rest and fail.
while true; do
  for pid in "${pids[@]}"; do
    if ! kill -0 "$pid" 2>/dev/null; then
      echo "a stack process exited early; server logs follow" >&2
      cat "$work"/*.log >&2
      exit 1
    fi
  done
  sleep 1
done
