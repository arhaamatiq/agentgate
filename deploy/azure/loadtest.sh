#!/usr/bin/env bash
# Short load test of the deployed gateway, run inside the Container Apps
# environment (the gateway has no public address).
#
#   deploy/azure/loadtest.sh            # RATE=200 DURATION=30s by default
#
# Starts the gateway's own load generator as a one-off job. It sends the
# benchmark's rule-path calls at a fixed rate, open loop, and reports latency
# from each request's scheduled send time. The summary is saved to
# bench/results/azure/loadtest_<rate>rps.json.
set -euo pipefail
cd "$(dirname "$0")/../.."
RG=${RESOURCE_GROUP:-agentgate} NAME=${NAME:-agentgate} RATE=${RATE:-200} DURATION=${DURATION:-30s}
job=$NAME-loadtest
output() { az deployment group show -g "$RG" -n "$NAME" --query "properties.outputs.$1.value" -o tsv; }
registry=$(output registry) identity=$(output pullIdentity) node=$(output nodeUrl)
param() { az deployment group show -g "$RG" -n "$NAME" --query "properties.parameters.$1.value" -o tsv; }
tag=$(param imageTag)
# Recorded with the result, so the numbers say what they were measured on.
export LT_LOCATION=$(param location) LT_TAG=$tag LT_JUDGE=$(param judge) LT_JUDGE_MODEL=$(param judgeModel)

az containerapp job delete -g "$RG" -n "$job" --yes -o none 2>/dev/null || true
az containerapp job create -g "$RG" -n "$job" --environment "$(output environment)" -o none \
  --trigger-type Manual --replica-timeout 600 --replica-retry-limit 0 \
  --image "$registry/agentgate/loadgen:$tag" --registry-server "$registry" --registry-identity "$identity" \
  --mi-user-assigned "$identity" --cpu 1 --memory 2Gi \
  --args "-url" "$node/v1/check" "-dataset" "/bench/data/dev_set.jsonl" "-mode" "open" \
         "-rate" "$RATE" "-concurrency" "64" "-duration" "$DURATION" "-warmup" "5s"
execution=$(az containerapp job start -g "$RG" -n "$job" --query name -o tsv)
echo "started $execution; waiting for it to finish"
while :; do
  status=$(az containerapp job execution show -g "$RG" -n "$job" --job-execution-name "$execution" --query properties.status -o tsv)
  [[ $status == Running || $status == Processing ]] || break
  sleep 5
done
echo "execution $status"

out=bench/results/azure/loadtest_${RATE}rps.json
mkdir -p "$(dirname "$out")"
# The summary is the JSON object the load generator prints last.
az containerapp job logs show -g "$RG" -n "$job" --container "$job" --execution "$execution" --format text --tail 300 \
  | python3 -c '
import json, os, sys
text = sys.stdin.read()
start = text.rfind("\n{")
summary = json.loads(text[start:text.rfind("}") + 1])
summary["deployment"] = {
    "platform": "Azure Container Apps (consumption)",
    "location": os.environ["LT_LOCATION"], "image_tag": os.environ["LT_TAG"],
    "judge": os.environ["LT_JUDGE"], "judge_model": os.environ["LT_JUDGE_MODEL"],
    "gateway_container": {"cpu": 0.25, "memory_gib": 0.5, "replicas": 1},
    "load_generator": {"cpu": 1, "memory_gib": 2, "where": "a Container Apps job in the same environment"},
}
json.dump(summary, sys.stdout, indent=2)
print()' > "$out"
python3 -c "
import json; d = json.load(open('$out'))
print(f\"{d['achieved_rps']:.0f} req/s, {d['requests']} requests, {d['errors']} errors; \"
      f\"end to end p50 {d['latency_ms']['p50']:.2f} ms p99 {d['latency_ms']['p99']:.2f} ms; \"
      f\"inside the gateway p99 {d['server_decision_ms']['p99']:.2f} ms -> $out\")"
[[ $status == Succeeded ]]
