#!/usr/bin/env bash
# Start an unmodified ContextForge gateway on 127.0.0.1 with one plugin config.
#
#   harness/start_contextforge.sh <plugin-config.yaml> <port> <run-dir>
#
#   CF_SRC   ContextForge checkout (for its bundled plugins/ packages)
#   CF_PY    interpreter with mcp-contextforge-gateway installed
#
# SQLite database, in-memory cache, and log files all live in <run-dir>. The
# gateway is started from <run-dir>, so nothing is written to the checkout.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
config=$(cd "$(dirname "$1")" && pwd)/$(basename "$1") port=$2 run=$3
: "${CF_SRC:?set CF_SRC to the ContextForge checkout}" "${CF_PY:?set CF_PY}"
mkdir -p "$run" && cd "$run"
# The SSE route answers through a loopback call to the gateway's own port.
export HOST=127.0.0.1 PORT="$port"
export DATABASE_URL="sqlite:///$run/mcp.db" CACHE_TYPE=memory
# Local test secrets only. They sign tokens for this throwaway instance.
export JWT_SECRET_KEY=local-test-key-for-the-agentgate-harness-0001
export AUTH_ENCRYPTION_SECRET=local-test-salt-for-the-agentgate-harness-01
export PLATFORM_ADMIN_EMAIL=admin@example.com PLATFORM_ADMIN_PASSWORD=Local-test-Passw0rd-18444
export DEFAULT_USER_PASSWORD=Local-test-Passw0rd-18445
# The harness names the calling agent in a request header. ContextForge shows
# plugins the headers it will send upstream, so the two headers are put on its
# passthrough list (a documented setting).
export ENABLE_HEADER_PASSTHROUGH=true PASSTHROUGH_HEADERS_SOURCE=env
export DEFAULT_PASSTHROUGH_HEADERS='["X-AgentGate-Agent","X-AgentGate-Session"]'
export SSRF_ALLOW_LOCALHOST=true SSRF_ALLOW_PRIVATE_NETWORKS=true
# The gateway limits each client to 100 requests a minute on some routes;
# a replay sends thousands, so the limiter is off (a documented setting).
export RATE_LIMITING_ENABLED=false TOOL_RATE_LIMIT=0
export PLUGINS_ENABLED=true PLUGINS_CONFIG_FILE="$config"
export LOG_LEVEL=${LOG_LEVEL:-WARNING} OTEL_ENABLE_OBSERVABILITY=false
export PYTHONPATH="$here:$CF_SRC:$CF_SRC/plugins/external/cedar:$CF_SRC/plugins/external/opa${PYTHONPATH:+:$PYTHONPATH}"
exec "$CF_PY" -m uvicorn mcpgateway.main:app --host 127.0.0.1 --port "$port" --log-level warning
