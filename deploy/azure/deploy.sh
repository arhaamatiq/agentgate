#!/usr/bin/env bash
# Deploy the AgentGate Cloud reference deployment to Azure Container Apps.
#
#   az login                    # once
#   deploy/azure/deploy.sh
#
#   RESOURCE_GROUP   default agentgate
#   LOCATION         default: the first region the subscription's policy allows, else eastus
#   NAME             default agentgate (prefix of every resource: 3-12 lowercase letters and digits)
#   JUDGE            the judge's model. Default: azure-openai if the subscription has quota for it, else none.
#                      azure-openai  a gpt-4o-mini deployment in this resource group
#                      openai        api.openai.com, with the OPENAI_API_KEY in your environment
#                      none          no model: calls the rules cannot settle are blocked
#   POSTGRES         false (default) | true
#   MIN_REPLICAS     0 (default: scale to zero when unused) | 1
#   TAG              image tag (default: the current commit)
#
# The admin token, the feed token and the database password are generated on
# the first run and kept in deploy/azure/.env (git-ignored), so running this
# again updates the deployment in place.
set -euo pipefail
cd "$(dirname "$0")/../.."
here=deploy/azure
RG=${RESOURCE_GROUP:-agentgate} NAME=${NAME:-agentgate}
POSTGRES=${POSTGRES:-false} MIN_REPLICAS=${MIN_REPLICAS:-0}
TAG=${TAG:-$(git rev-parse --short HEAD)}

az account show --query name -o tsv >/dev/null || { echo "not signed in: run 'az login'" >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "Docker is not running" >&2; exit 1; }

# A student subscription carries a policy that allows only a few regions.
if [[ -z ${LOCATION:-} ]]; then
  LOCATION=$(az policy assignment list --query "[].parameters.listOfAllowedLocations.value[] | [0]" -o tsv 2>/dev/null || true)
  LOCATION=${LOCATION:-eastus}
fi
if [[ -z ${JUDGE:-} ]]; then
  quota=$(az cognitiveservices usage list -l "$LOCATION" \
    --query "[?name.value=='OpenAI.GlobalStandard.gpt-4o-mini'].limit | [0]" -o tsv 2>/dev/null || true)
  if [[ ${quota%.*} =~ ^[0-9]+$ && ${quota%.*} -gt 0 ]]; then JUDGE=azure-openai; else JUDGE=none; fi
  echo "judge: $JUDGE (gpt-4o-mini quota in $LOCATION: ${quota:-none})"
fi
JUDGE_KEY=
if [[ $JUDGE == openai ]]; then
  JUDGE_KEY=${OPENAI_API_KEY:?JUDGE=openai needs OPENAI_API_KEY in the environment}
fi
echo "resource group $RG in $LOCATION, judge $JUDGE, postgres $POSTGRES, image tag $TAG"

if [[ ! -f $here/.env ]]; then
  umask 077
  { echo "ADMIN_TOKEN=$(openssl rand -hex 24)"
    echo "FEED_TOKEN=$(openssl rand -hex 24)"
    echo "POSTGRES_PASSWORD=$(openssl rand -hex 24)"; } > $here/.env
  echo "generated secrets in $here/.env"
fi
# shellcheck disable=SC1091
source $here/.env

providers=(Microsoft.App Microsoft.OperationalInsights Microsoft.ContainerRegistry Microsoft.ManagedIdentity)
[[ $JUDGE == azure-openai ]] && providers+=(Microsoft.CognitiveServices)
[[ $POSTGRES == true ]] && providers+=(Microsoft.DBforPostgreSQL)
for p in "${providers[@]}"; do
  [[ $(az provider show -n "$p" --query registrationState -o tsv) == Registered ]] || az provider register -n "$p" --wait
done

az group create -n "$RG" -l "$LOCATION" -o none
deploy() { # deploy <deployApps>
  az deployment group create -g "$RG" -n "$NAME" -f $here/main.bicep -o none --parameters \
    name="$NAME" imageTag="$TAG" deployApps="$1" judge="$JUDGE" postgres="$POSTGRES" minReplicas="$MIN_REPLICAS" \
    adminToken="$ADMIN_TOKEN" feedToken="$FEED_TOKEN" postgresPassword="$POSTGRES_PASSWORD" judgeApiKey="$JUDGE_KEY"
}
output() { az deployment group show -g "$RG" -n "$NAME" --query "properties.outputs.$1.value" -o tsv; }

echo "== 1/3 registry, identity, logs, environment$([[ $JUDGE == azure-openai ]] && echo ', model deployment')"
deploy false
registry=$(output registry)

echo "== 2/3 images -> $registry (tag $TAG)"
az acr login -n "${registry%%.*}"
build() { docker buildx build --platform linux/amd64 --provenance=false --push -t "$registry/agentgate/$1:$TAG" "${@:2}"; }
build gateway --build-arg VERSION="$TAG" gateway
build judge -f Dockerfile.judge .
build cloud --build-arg VERSION="$TAG" -f Dockerfile.cloud .
build demo-agents integrations/acs
build loadgen --build-arg GATEWAY_IMAGE="$registry/agentgate/gateway:$TAG" -f $here/Dockerfile.loadgen .

echo "== 3/3 container apps"
deploy true
url=$(output url)
echo
echo "AgentGate Cloud: $url"
echo "Admin token:     in $here/.env (ADMIN_TOKEN)"
echo "Check it:        $here/smoke.py $url"
