# AgentGate Cloud on Azure

A reference deployment on Azure Container Apps: the web app and management
API on a public address, and one gateway node behind them.

```
internet ──► cloud  (public)     web app + management API
                │
                ▼
             node   (internal)   gateway + LLM judge + demo agents, one replica
                                    │
                                    └──► Azure OpenAI model deployment (the judge's model)
```

| Resource | What it is for |
|---|---|
| Container Apps environment + Log Analytics | runs both apps; every decision's audit record goes to the log |
| Container registry (Basic) | the five images; the apps pull with a managed identity, so no registry password exists |
| `<name>-cloud` | [`Dockerfile.cloud`](../../Dockerfile.cloud): the management API serving the built web app |
| `<name>-node` | the gateway with its decision feed on, the judge beside it, and the [demo agents](../../integrations/acs/demo) |
| Azure OpenAI account + `gpt-4o-mini` deployment (`JUDGE=azure-openai`) | the judge's model, reached through its OpenAI-compatible endpoint |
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
  takes the first one its policy lists; set `LOCATION` to choose another
  (`az policy assignment list --query "[].parameters.listOfAllowedLocations.value[]" -o tsv`).
- **The judge's model.** With quota for `gpt-4o-mini` in the subscription, the
  script deploys it in Azure OpenAI (`JUDGE=azure-openai`). Student and trial
  subscriptions usually have none; the script then deploys without a model
  (`JUDGE=none`), and calls the rules cannot settle are blocked, which is what
  the gateway does whenever it has no judge. `JUDGE=openai` uses
  api.openai.com instead, with the `OPENAI_API_KEY` in your environment
  stored as a Container Apps secret.
- **Secrets.** The admin token (needed to change anything through the web
  app), the feed token and the database password are generated on the first
  run into `deploy/azure/.env`, which git ignores.

## Check it

```bash
deploy/azure/smoke.py https://<the URL deploy.sh printed>
```

Six checks through the public URL: the web app loads, the API answers, a
write without the token is refused, the node is online with its feed on, the
history holds allowed and blocked decisions, and new ones arrive over SSE.

```bash
deploy/azure/loadtest.sh
```

Runs the gateway's load generator as a one-off job inside the environment
(200 requests per second for 30 seconds unless `RATE` and `DURATION` say
otherwise) and saves its summary under `bench/results/azure/`.

## Remove it

```bash
az group delete --name agentgate
```
