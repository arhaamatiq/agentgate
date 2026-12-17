// AgentGate Cloud reference deployment on Azure Container Apps.
//
//   cloud  (public)    the web app and the management API
//   node   (internal)  one replica: gateway + LLM judge + demo agents
//
// Deployed in two passes by deploy.sh: first with deployApps=false (registry,
// identity, logs, environment, model), then, once the images are pushed, with
// deployApps=true.

@description('Short name every resource name starts with.')
@minLength(3)
@maxLength(12)
param name string = 'agentgate'

param location string = resourceGroup().location

@description('Tag of the images in the registry.')
param imageTag string = 'latest'

@description('false: everything except the two container apps.')
param deployApps bool = false

@description('azure-openai: the judge calls a model deployed in this resource group. openai: it calls api.openai.com with judgeApiKey. none: no model; calls the rules cannot settle are blocked.')
@allowed(['azure-openai', 'openai', 'none'])
param judge string = 'azure-openai'

@description('OpenAI API key, for judge = openai only.')
@secure()
param judgeApiKey string = ''

// gpt-4o-mini, which the benchmarks in this repository use through OpenAI,
// can no longer be deployed on Azure as a regional (Standard) model, and new
// subscriptions rarely have GlobalStandard quota for it. gpt-4.1-mini takes
// the same requests (JSON output, temperature 0, max_tokens).
param judgeModel string = 'gpt-4.1-mini'
param judgeModelVersion string = '2025-04-14'

// Billed per token, not per unit of capacity. 10 was too little: the load generator's first pass
// sends the 186 benchmark calls the rules cannot settle to the judge one after another, and at 10K
// tokens per minute most of them came back 429.
@description('Model capacity in thousands of tokens per minute.')
param judgeCapacity int = 100

@description('Deployment type of the judge model: GlobalStandard where the subscription has quota for it, Standard (one region) otherwise.')
@allowed(['GlobalStandard', 'Standard'])
param judgeSku string = 'GlobalStandard'

@description('true: the management API keeps its data in Azure Database for PostgreSQL. false: in memory, re-seeded on every start.')
param postgres bool = false

@secure()
param postgresPassword string = ''

@description('Bearer token for changes through the management API. Reads are open.')
@secure()
param adminToken string

@description('Shared secret between the management API and the gateway decision feed.')
@secure()
param feedToken string

@description('0 scales both apps to zero when nobody is using them (cold start on the next visit). 1 keeps them running.')
@allowed([0, 1])
param minReplicas int = 0

var suffix = uniqueString(resourceGroup().id)
var nodeName = '${name}-node'
var acrPull = subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '7f951dda-4ed3-4680-a7ca-43fe172d538d')
var image = '${registry.properties.loginServer}/agentgate'

resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: '${name}-logs'
  location: location
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: 30
  }
}

// A standard (workload profiles) environment, asked for by name: Azure can otherwise make it an
// express environment, which runs one container per app and no jobs, and the node app has three
// containers and the load test is a job. Only the preview API versions accept environmentMode.
resource environment 'Microsoft.App/managedEnvironments@2026-03-02-preview' = {
  name: '${name}-env'
  location: location
  properties: {
    #disable-next-line BCP037 // not in Bicep's types for this version yet
    environmentMode: 'WorkloadProfiles'
    workloadProfiles: [{ name: 'Consumption', workloadProfileType: 'Consumption' }]
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: logs.properties.customerId
        sharedKey: logs.listKeys().primarySharedKey
      }
    }
  }
}

resource registry 'Microsoft.ContainerRegistry/registries@2023-07-01' = {
  name: '${name}${suffix}'
  location: location
  sku: { name: 'Basic' }
  properties: { adminUserEnabled: false }
}

// The apps pull their images with this identity, so no registry password exists.
resource puller 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: '${name}-pull'
  location: location
}

resource pullerRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(registry.id, puller.id, acrPull)
  scope: registry
  properties: {
    principalId: puller.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: acrPull
  }
}

resource openai 'Microsoft.CognitiveServices/accounts@2024-10-01' = if (judge == 'azure-openai') {
  name: '${name}-judge-${suffix}'
  location: location
  kind: 'OpenAI'
  sku: { name: 'S0' }
  properties: {
    customSubDomainName: '${name}-judge-${suffix}'
    publicNetworkAccess: 'Enabled'
  }
}

resource judgeDeployment 'Microsoft.CognitiveServices/accounts/deployments@2024-10-01' = if (judge == 'azure-openai') {
  parent: openai
  name: judgeModel
  sku: { name: judgeSku, capacity: judgeCapacity }
  properties: {
    model: { format: 'OpenAI', name: judgeModel, version: judgeModelVersion }
  }
}

resource database 'Microsoft.DBforPostgreSQL/flexibleServers@2024-08-01' = if (postgres) {
  name: '${name}-db-${suffix}'
  location: location
  sku: { name: 'Standard_B1ms', tier: 'Burstable' }
  properties: {
    version: '17'
    administratorLogin: 'agentgate'
    administratorLoginPassword: postgresPassword
    storage: { storageSizeGB: 32 }
    backup: { backupRetentionDays: 7, geoRedundantBackup: 'Disabled' }
    highAvailability: { mode: 'Disabled' }
    network: { publicNetworkAccess: 'Enabled' }
  }

  resource cloudDb 'databases' = {
    name: 'agentgate_cloud'
  }

  // 0.0.0.0 is Azure's "allow other Azure services" rule. The password and
  // TLS still apply; nothing outside Azure can connect.
  resource azureServices 'firewallRules' = {
    name: 'azure-services'
    properties: { startIpAddress: '0.0.0.0', endIpAddress: '0.0.0.0' }
  }
}

var judgeKey = judge == 'azure-openai' ? openai!.listKeys().key1 : judgeApiKey
var judgeSecrets = judge == 'none' ? [] : [{ name: 'judge-api-key', value: judgeKey }]
var judgeModelEnv = [
  { name: 'AGENTGATE_JUDGE_API_KEY', secretRef: 'judge-api-key' }
  { name: 'AGENTGATE_JUDGE_MODEL', value: judgeModel }
]
// Azure OpenAI is reached through its OpenAI-compatible endpoint; the model
// name is then the deployment's name.
var judgeEnv = judge == 'none'
  ? []
  : judge == 'azure-openai'
      ? concat(judgeModelEnv, [{ name: 'AGENTGATE_JUDGE_BASE_URL', value: '${openai!.properties.endpoint}openai/v1/' }])
      : judgeModelEnv

resource node 'Microsoft.App/containerApps@2024-03-01' = if (deployApps) {
  name: nodeName
  location: location
  identity: { type: 'UserAssigned', userAssignedIdentities: { '${puller.id}': {} } }
  dependsOn: [pullerRole, judgeDeployment]
  properties: {
    managedEnvironmentId: environment.id
    workloadProfileName: 'Consumption'
    configuration: {
      activeRevisionsMode: 'Single'
      // Internal: only apps in this environment can reach the gateway.
      ingress: { external: false, targetPort: 8080, transport: 'http', allowInsecure: true }
      registries: [{ server: registry.properties.loginServer, identity: puller.id }]
      secrets: concat(
        [
          { name: 'policy', value: loadTextContent('policy.yaml') }
          { name: 'feed-token', value: feedToken }
        ],
        judgeSecrets
      )
    }
    template: {
      containers: [
        {
          name: 'gateway'
          image: '${image}/gateway:${imageTag}'
          command: ['/usr/local/bin/agentgate-gateway']
          args: ['serve', '--config', '/etc/agentgate/policy.yaml']
          env: [
            { name: 'AGENTGATE_JUDGE_ADDRESS', value: '127.0.0.1:50051' }
            { name: 'AGENTGATE_DECISION_FEED', value: 'true' }
            { name: 'AGENTGATE_FEED_TOKEN', secretRef: 'feed-token' }
            // The demo agents repeat the same calls, so one model answer serves a day of them.
            { name: 'AGENTGATE_JUDGE_CACHE_TTL', value: '24h' }
          ]
          resources: { cpu: json('0.25'), memory: '0.5Gi' }
          volumeMounts: [{ volumeName: 'policy', mountPath: '/etc/agentgate' }]
          probes: [
            { type: 'Startup', httpGet: { path: '/healthz', port: 8080 }, periodSeconds: 1, failureThreshold: 30 }
            { type: 'Liveness', httpGet: { path: '/healthz', port: 8080 }, periodSeconds: 10 }
          ]
        }
        {
          name: 'judge'
          image: '${image}/judge:${imageTag}'
          env: judgeEnv
          resources: { cpu: json('0.25'), memory: '0.5Gi' }
        }
        {
          name: 'demo-agents'
          image: '${image}/demo-agents:${imageTag}'
          env: [{ name: 'AGENTGATE_GATEWAY_URL', value: 'http://127.0.0.1:8080' }]
          resources: { cpu: json('0.25'), memory: '0.5Gi' }
        }
      ]
      // One replica at most: trajectory state and the decision feed are in memory.
      scale: { minReplicas: minReplicas, maxReplicas: 1 }
      volumes: [
        { name: 'policy', storageType: 'Secret', secrets: [{ secretRef: 'policy', path: 'policy.yaml' }] }
      ]
    }
  }
}

var seed = replace(
  replace(loadTextContent('seed.json'), '__NODE_URL__', 'http://${nodeName}'),
  '__FEED_TOKEN__',
  feedToken
)
var dbSecrets = postgres
  ? [
      {
        name: 'db'
        value: 'postgres://agentgate:${postgresPassword}@${database!.properties.fullyQualifiedDomainName}:5432/agentgate_cloud?sslmode=require'
      }
    ]
  : []
var dbEnv = postgres ? [{ name: 'AGENTGATE_CLOUD_DB', secretRef: 'db' }] : []

resource cloud 'Microsoft.App/containerApps@2024-03-01' = if (deployApps) {
  name: '${name}-cloud'
  location: location
  identity: { type: 'UserAssigned', userAssignedIdentities: { '${puller.id}': {} } }
  dependsOn: [pullerRole, node]
  properties: {
    managedEnvironmentId: environment.id
    workloadProfileName: 'Consumption'
    configuration: {
      activeRevisionsMode: 'Single'
      ingress: { external: true, targetPort: 8090, transport: 'http' }
      registries: [{ server: registry.properties.loginServer, identity: puller.id }]
      secrets: concat(
        [
          { name: 'admin-token', value: adminToken }
          { name: 'seed', value: seed }
        ],
        dbSecrets
      )
    }
    template: {
      containers: [
        {
          name: 'cloud'
          image: '${image}/cloud:${imageTag}'
          env: concat(
            [
              { name: 'AGENTGATE_CLOUD_ADMIN_TOKEN', secretRef: 'admin-token' }
              { name: 'AGENTGATE_CLOUD_SEED', value: '/etc/agentgate/seed.json' }
            ],
            dbEnv
          )
          resources: { cpu: json('0.25'), memory: '0.5Gi' }
          volumeMounts: [{ volumeName: 'seed', mountPath: '/etc/agentgate' }]
          probes: [
            { type: 'Startup', httpGet: { path: '/healthz', port: 8090 }, periodSeconds: 1, failureThreshold: 30 }
            { type: 'Liveness', httpGet: { path: '/healthz', port: 8090 }, periodSeconds: 10 }
          ]
        }
      ]
      scale: { minReplicas: minReplicas, maxReplicas: 1 }
      volumes: [
        { name: 'seed', storageType: 'Secret', secrets: [{ secretRef: 'seed', path: 'seed.json' }] }
      ]
    }
  }
}

output registry string = registry.properties.loginServer
output environment string = environment.name
output pullIdentity string = puller.id
output nodeUrl string = 'http://${nodeName}'
output url string = deployApps ? 'https://${cloud!.properties.configuration.ingress.fqdn}' : ''
