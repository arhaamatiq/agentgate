#!/usr/bin/env bash
# Deploy the AgentGate Cloud reference deployment to Azure Container Apps.
#
#   az login                    # once
#   deploy/azure/deploy.sh
#
#   RESOURCE_GROUP   default agentgate
#   LOCATION         default: the first region the subscription's policy allows that has quota for
#                    the judge's model, else the first allowed region, else eastus
#   NAME             default agentgate (prefix of every resource: 3-12 lowercase letters and digits)
#   JUDGE            the judge's model. Default: azure-openai if the subscription has quota for it, else none.
#                      azure-openai  a JUDGE_MODEL deployment in this resource group (GlobalStandard,
#                                    or Standard in one region when that is where the quota is)
#                      openai        api.openai.com, with the OPENAI_API_KEY in your environment
#                      none          no model: calls the rules cannot settle are blocked
#   JUDGE_MODEL      default gpt-4.1-mini (JUDGE_MODEL_VERSION default 2025-04-14)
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
JUDGE_MODEL=${JUDGE_MODEL:-gpt-4.1-mini} JUDGE_MODEL_VERSION=${JUDGE_MODEL_VERSION:-2025-04-14}
TAG=${TAG:-$(git rev-parse --short HEAD)}

az account show --query name -o tsv >/dev/null || { echo "not signed in: run 'az login'" >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "Docker is not running" >&2; exit 1; }

# Quota is read through this provider, so it is registered before anything else.
[[ $(az provider show -n Microsoft.CognitiveServices --query registrationState -o tsv) == Registered ]] ||
  az provider register -n Microsoft.CognitiveServices --wait

# Thousands of tokens per minute of the judge's model this subscription may deploy in a region, per
# deployment type. Some quota names drop the dash after "gpt" (gpt4.1-mini), so both spellings are asked for.
quota() { # quota <location> <GlobalStandard|Standard>
  local q
  q=$(az cognitiveservices usage list -l "$1" -o tsv \
    --query "[?name.value=='OpenAI.$2.$JUDGE_MODEL' || name.value=='OpenAI.$2.${JUDGE_MODEL/gpt-/gpt}'].limit | [0]" 2>/dev/null || true)
  q=${q%.*}
  [[ $q =~ ^[0-9]+$ ]] && echo "$q" || echo 0
}

# A student subscription carries a policy that allows only a few regions, and
# model quota is often in only one of them: take the first allowed region that
# has it, unless LOCATION or JUDGE says otherwise.
allowed=$(az policy assignment list --query "[].parameters.listOfAllowedLocations.value[]" -o tsv 2>/dev/null || true)
JUDGE_SKU=GlobalStandard
if [[ -z ${JUDGE:-} || ${JUDGE:-} == azure-openai ]]; then
  for loc in ${LOCATION:-${allowed:-eastus}}; do
    for sku in GlobalStandard Standard; do
      if (( $(quota "$loc" "$sku") > 0 )); then LOCATION=$loc JUDGE=azure-openai JUDGE_SKU=$sku; break 2; fi
    done
  done
fi
LOCATION=${LOCATION:-$(head -n1 <<<"${allowed:-eastus}")}
LOCATION=${LOCATION:-eastus}
if [[ -z ${JUDGE:-} ]]; then JUDGE=none; fi
if [[ $JUDGE == azure-openai && $(quota "$LOCATION" "$JUDGE_SKU") == 0 ]]; then
  echo "JUDGE=azure-openai, but there is no $JUDGE_MODEL quota in $LOCATION" >&2
  exit 1
fi
echo "judge: $JUDGE$([[ $JUDGE == azure-openai ]] && echo " ($JUDGE_MODEL $JUDGE_MODEL_VERSION, $JUDGE_SKU deployment)")"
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
[[ $POSTGRES == true ]] && providers+=(Microsoft.DBforPostgreSQL)
for p in "${providers[@]}"; do
  [[ $(az provider show -n "$p" --query registrationState -o tsv) == Registered ]] || az provider register -n "$p" --wait
done

# The group's own location is only where its metadata lives; every resource is placed in $LOCATION.
az group show -n "$RG" -o none 2>/dev/null || az group create -n "$RG" -l "$LOCATION" -o none
deploy() { # deploy <deployApps>
  az deployment group create -g "$RG" -n "$NAME" -f $here/main.bicep -o none --parameters \
    name="$NAME" location="$LOCATION" imageTag="$TAG" deployApps="$1" postgres="$POSTGRES" minReplicas="$MIN_REPLICAS" \
    judge="$JUDGE" judgeSku="$JUDGE_SKU" judgeModel="$JUDGE_MODEL" judgeModelVersion="$JUDGE_MODEL_VERSION" \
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

# Pass 1 re-applies the model account, which can then stay "Accepted" for a few minutes; pass 3
# references it again and Azure refuses to touch an account that is still provisioning.
if [[ $JUDGE == azure-openai ]]; then
  for _ in $(seq 60); do
    state=$(az cognitiveservices account list -g "$RG" --query "[?kind=='OpenAI'].properties.provisioningState | [0]" -o tsv)
    [[ $state == Succeeded ]] && break
    echo "model account: $state, waiting"
    sleep 10
  done
fi

echo "== 3/3 container apps"
deploy true
url=$(output url)
echo
echo "AgentGate Cloud: $url"
echo "Admin token:     in $here/.env (ADMIN_TOKEN)"
echo "Check it:        $here/smoke.py $url"
