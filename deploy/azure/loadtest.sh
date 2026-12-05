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
#
# Before it measures, the load generator sends every benchmark call once to
# learn which ones the rules decide. The rest go to the judge's model one at a
# time, so a first run takes several minutes; the gateway caches the judge's
# answers for a day, and runs after that start within a minute.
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
# Defined in YAML because the CLI's --args takes no value that starts with a dash, and every
# load generator flag does.
env_id=$(az containerapp env show -g "$RG" -n "$(output environment)" --query id -o tsv)
spec=$(mktemp)
trap 'rm -f "$spec"' EXIT
cat > "$spec" <<YAML
location: $LT_LOCATION
identity:
  type: UserAssigned
  userAssignedIdentities:
    "$identity": {}
properties:
  environmentId: "$env_id"
  workloadProfileName: Consumption
  configuration:
    triggerType: Manual
    replicaTimeout: 1800
    replicaRetryLimit: 0
    manualTriggerConfig: { parallelism: 1, replicaCompletionCount: 1 }
    registries:
      - server: "$registry"
        identity: "$identity"
  template:
    containers:
      - name: $job
        image: "$registry/agentgate/loadgen:$tag"
        resources: { cpu: 1, memory: 2Gi }
        args: ["-url", "$node/v1/check", "-dataset", "/bench/data/dev_set.jsonl", "-mode", "open",
               "-rate", "$RATE", "-concurrency", "64", "-duration", "$DURATION", "-warmup", "5s", "-compact"]
YAML
az containerapp job create -g "$RG" -n "$job" --yaml "$spec" -o none
execution=$(az containerapp job start -g "$RG" -n "$job" --query name -o tsv)
echo "started $execution; waiting for it to finish"
while :; do
  status=$(az containerapp job execution show -g "$RG" -n "$job" --job-execution-name "$execution" --query properties.status -o tsv)
  [[ $status == Running || $status == Processing ]] || break
  sleep 5
done
echo "execution $status"
[[ $status == Succeeded ]] || {
  echo "the job did not succeed; its log: az containerapp job logs show -g $RG -n $job --container $job --execution $execution" >&2
  exit 1
}

out=bench/results/azure/loadtest_${RATE}rps.json
mkdir -p "$(dirname "$out")"
# A finished execution's replica is gone, and its console log with it, so the summary (the one-line
# JSON object the load generator prints last) is read from the environment's Log Analytics
# workspace. Lines arrive there a few minutes after they are written.
workspace=$(az monitor log-analytics workspace show -g "$RG" -n "$NAME-logs" --query customerId -o tsv)
query="ContainerAppConsoleLogs_CL
| where ContainerGroupName_s startswith '$execution' and ContainerName_s == '$job' and Log_s startswith '{'
| top 1 by TimeGenerated desc | project Log_s"
summary=
for _ in $(seq 60); do
  summary=$(az monitor log-analytics query -w "$workspace" --analytics-query "$query" --query "[0].Log_s" -o tsv 2>/dev/null || true)
  [[ -n $summary ]] && break
  sleep 10
done
[[ -n $summary ]] || { echo "no summary in Log Analytics after 10 minutes" >&2; exit 1; }
SUMMARY=$summary python3 -c '
import json, os, sys
summary = json.loads(os.environ["SUMMARY"])
summary["deployment"] = {
    "platform": "Azure Container Apps (Consumption workload profile)",
    "location": os.environ["LT_LOCATION"], "image_tag": os.environ["LT_TAG"],
    "judge": os.environ["LT_JUDGE"], "judge_model": os.environ["LT_JUDGE_MODEL"],
    "gateway_container": {"cpu": 0.25, "memory_gib": 0.5, "replicas": 1},
    "load_generator": {"cpu": 1, "memory_gib": 2, "where": "a Container Apps job in the same environment"},
}
json.dump(summary, sys.stdout, indent=2)
print()' > "$out.tmp"
mv "$out.tmp" "$out"
python3 -c "
import json; d = json.load(open('$out'))
print(f\"{d['achieved_rps']:.0f} req/s, {d['requests']} requests, {d['errors']} errors; \"
      f\"end to end p50 {d['latency_ms']['p50']:.2f} ms p99 {d['latency_ms']['p99']:.2f} ms; \"
      f\"inside the gateway p99 {d['server_decision_ms']['p99']:.2f} ms -> $out\")"
[[ $status == Succeeded ]]
