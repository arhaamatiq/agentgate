# AgentGate Cloud on Azure

A reference deployment on Azure Container Apps: the web app and management
API on a public address, and one gateway node behind them.

```
internet ──► cloud  (public)     web app + management API
                │
                ▼
             node   (internal)   gateway + LLM judge + demo agents, one replica
                                    │
                                    └──► Azure OpenAI (Microsoft Foundry) model deployment: the judge's model
```

| Resource | What it is for |
|---|---|
| Container Apps environment + Log Analytics | runs both apps; every decision's audit record goes to the log |
| Container registry (Basic) | the five images; the apps pull with a managed identity, so no registry password exists |
| `<name>-cloud` | [`Dockerfile.cloud`](../../Dockerfile.cloud): the management API serving the built web app |
| `<name>-node` | the gateway with its decision feed on, the judge beside it, and the [demo agents](../../integrations/acs/demo) |
| Azure OpenAI account + `gpt-4.1-mini` deployment (`JUDGE=azure-openai`) | the judge's model, reached through its OpenAI-compatible endpoint |
| Azure Database for PostgreSQL (optional, `POSTGRES=true`) | the management API's data. Without it the data is in memory and re-seeded on each start |

The gateway has no public address. Its state and decision feed are in memory,
so the node is held to one replica. Both apps scale to zero when nobody is
using them; the first visit after that waits a few seconds for a cold start
and the node shows as offline until it is up. `MIN_REPLICAS=1` keeps them
running.

The demo agents are Microsoft Agent Framework agents whose model is scripted
and whose tools are stubs. They exist so the deployment has real decisions to
show. Their policies are in [`policy.yaml`](policy.yaml) (what the gateway
enforces) and [`seed.json`](seed.json) (what the web app shows); a test keeps
the two in agreement.

## Deploy

Needs the Azure CLI, Docker, and a subscription (Azure for Students works).

```bash
az login
```

```bash
deploy/azure/deploy.sh
```

The script registers the resource providers, creates the resource group,
deploys [`main.bicep`](main.bicep) without the apps, builds and pushes the
images for `linux/amd64`, then deploys the apps and prints the URL. Running it
again updates the deployment in place. Options are environment variables,
listed at the top of [`deploy.sh`](deploy.sh).

- **Region.** A student subscription allows only a few regions. The script
  takes the first one its policy lists in which the subscription has quota
  for the judge's model, else the first one it lists; set `LOCATION` to
  choose another
  (`az policy assignment list --query "[].parameters.listOfAllowedLocations.value[]" -o tsv`).
  A region can still refuse a Container Apps environment to a given
  subscription (Sweden Central did for the student subscription this was
  deployed from); the error says so, and `LOCATION` picks another.
- **The judge's model.** `gpt-4.1-mini` (2025-04-14) in Azure OpenAI
  (`JUDGE=azure-openai`), as a GlobalStandard deployment, or a Standard one
  in a single region when that is where the quota is. The benchmarks in this
  repository use `gpt-4o-mini` through OpenAI; Azure no longer accepts new
  regional deployments of that version and new subscriptions rarely have
  global quota for it. `gpt-4.1-mini` takes the judge's requests unchanged.
  `JUDGE_MODEL` and `JUDGE_MODEL_VERSION` choose another model. Without quota
  the script deploys without a model (`JUDGE=none`), and calls the rules
  cannot settle are blocked, which is what the gateway does whenever it has
  no judge. `JUDGE=openai` uses api.openai.com instead, with the
  `OPENAI_API_KEY` in your environment stored as a Container Apps secret.
- **Environment type.** The template asks for a workload profiles
  environment (Consumption profile). Azure can otherwise make it an express
  environment, which runs one container per app and no jobs; the node app runs
  three containers and the load test is a job. If an earlier run left an
  express environment (`az containerapp env show -g agentgate -n agentgate-env
  --query properties.environmentMode`), delete it with
  `az containerapp env delete` and run the script again.
- **Secrets.** The admin token (needed to change anything through the web
  app), the feed token and the database password are generated on the first
  run into `deploy/azure/.env`, which git ignores.

## Check it

```bash
deploy/azure/smoke.py https://<the URL deploy.sh printed>
```

Seven checks through the public URL: the web app loads, the API answers, a
write without the token is refused, the node is online with its feed on, the
history holds allowed and blocked decisions, the judge's model has decided the
calls the rules could not (rather than the gateway blocking them fail-closed),
and new decisions arrive over SSE.

```bash
deploy/azure/loadtest.sh
```

Runs the gateway's load generator as a one-off job inside the environment
(200 requests per second for 30 seconds unless `RATE` and `DURATION` say
otherwise) and saves its summary under `bench/results/azure/`. Before it
measures, the load generator sends each benchmark call once to keep the ones
the rules decide; the others go to the judge's model one at a time, so the
first run takes several minutes, and later runs start within a minute because
the gateway caches the judge's answers for a day. The summary is read from the
Log Analytics workspace, a few minutes after the job ends.

## Last run

On 2026-12-05 in `francecentral` (image `a44a848`, Azure for Students), with
the judge on `gpt-4.1-mini`: the smoke test passed 7 of 7 checks, the judge's
model decided 84 of the latest 500 decisions with none blocked fail-closed,
and the load test sent 6,000 calls at 200 per second with 0 errors, 7.98 ms
p99 end to end and 0.77 ms p99 inside the gateway (0.25 vCPU). Details in
[RESULTS.md](../../RESULTS.md#azure-container-apps); the raw results are in
[`bench/results/azure`](../../bench/results/azure/).

## Remove it

```bash
az group delete --name agentgate
```
