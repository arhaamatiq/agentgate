# AgentGate Cloud (web app)

The control-plane UI for AgentGate: projects, agents, policies, nodes,
integrations and a live feed of every decision your gateways make.

It is a React + TypeScript single-page app. It talks only to the management
API (`agentgate-cloud`, in [`../gateway`](../gateway)), which in turn talks to
the gateways registered as nodes. Enforcement never depends on this app: a
gateway keeps deciding whether or not anything here is running.

```
browser ──► agentgate-cloud (/api/v1, serves this app) ──► nodes (gateways)
```

## Pages

| Page | What it does |
|---|---|
| Overview | Counts, decision figures and a decisions-over-time chart for the latest 200, node health, a setup checklist and the latest decisions |
| Projects | Group agents; create, edit, delete |
| Agents | Persistent agent identities, their generated setup files and recent decisions |
| Connect agent | Pick framework, enforcement engine and deployment target from the integration registry, with a live preview of the files to add to the agent |
| Policies | Reusable scopes (operations, resources, rate limit) and their YAML |
| Nodes | Register gateways, check their health, download their policy file |
| Integrations | Everything the registry offers, available or planned |
| Activity | Decisions streamed live over Server-Sent Events, with filters, figures and a chart for what the filters match, and a detail view |

Everywhere:

- **⌘K / Ctrl K** opens a command palette: jump to any page, agent, project,
  policy or node, start an action (connect an agent, new project, new policy,
  register a node), or change the theme.
- **Light, dark or system.** The switch at the foot of the sidebar overrides
  the system setting; the choice is kept in this browser.
- **Charts come with their numbers.** Each chart has a Table view with every
  value, and its colours were checked for colour-vision deficiencies.

The type is Geist and Geist Mono (SIL Open Font License), bundled with the
app, so nothing is fetched from a font service.

Nothing about a particular framework or cloud is written into the app. The
choices, what works with what, and what is only planned all come from
`GET /api/v1/integrations`.

## Develop

Needs Node 24 and, for the API, Go.

```bash
# terminal 1: a gateway with its decision feed on
cd ../gateway && AGENTGATE_DECISION_FEED=true go run ./cmd/agentgate-gateway serve --config ../deploy/policy.yaml

# terminal 2: the management API (in-memory store; set AGENTGATE_CLOUD_DB for Postgres)
cd ../gateway && go run ./cmd/agentgate-cloud serve

# terminal 3: the app, with /api proxied to :8090
npm install
npm run dev
```

Then register `http://localhost:8080` under Nodes.

## Build

```bash
npm run build      # type-checks, then writes dist/
```

`agentgate-cloud` serves `dist/` when `AGENTGATE_CLOUD_WEB_DIR` points at it,
so the app and the API share one origin.

## Test

```bash
npm run typecheck
npm run lint            # typescript-eslint, react-hooks, jsx-a11y (strict)
npm test                # unit tests (Vitest): feed reducer, filters, registry rules
npm run e2e:install     # once: Playwright's Chromium
npm run e2e             # end-to-end (Playwright) and accessibility (axe)
```

The end-to-end suite mocks nothing. [`e2e/start-stack.sh`](e2e/start-stack.sh)
builds the real gateway and management API from `../gateway` and runs them on
ports 18080, 18090 and 18091 (the last with an admin token); the tests create
their data through the UI and the API, and every decision they look at is a
real `/v1/check` answered by the gateway and streamed to the browser.

What it covers:

- **Accessibility.** axe-core with the WCAG 2.0, 2.1 and 2.2 A/AA rule sets
  on every route, with each dialog, the decision detail, the command palette
  and a chart's table view open, in light and dark, and with the dark theme
  chosen over a light system setting: zero violations. Plus what axe cannot check: one `h1` and a title per
  route, focus moved to the heading on navigation, no sideways scrolling at
  320 CSS px, verdicts as icon and text, reduced motion.
- **Keyboard only.** Navigation → Activity → open a decision → close, the
  skip link, the setup-file tabs, connecting an agent, and the command
  palette, using nothing but Tab, Enter, Space, Escape, the arrow keys and
  Ctrl K.
- **Workflow.** Create a project, register the gateway as a node, connect a
  Microsoft Agent Framework agent on the Go gateway, write and assign a
  policy, read the generated YAML; incompatible combinations cannot be picked.
- **Activity.** A decision appears without a reload; filters; pause and
  resume; the detail view; per-agent block rate; the chart's counts.
- **View-only mode.** With `AGENTGATE_CLOUD_ADMIN_TOKEN` set the UI is
  read-only until unlocked, and the server refuses writes without the token.

To capture every page in light and dark (for docs):

```bash
SHOTS_DIR=/tmp/shots npx playwright test screenshots --project=open
```
