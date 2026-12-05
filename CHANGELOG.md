# Changelog

Changes to the Python library, the gateway and AgentGate Cloud. Benchmark rounds are recorded
in [bench/results/HISTORY.md](bench/results/HISTORY.md).

## Unreleased

### Fixed

- An exception inside a Tier 1 rule now blocks the call, under the policy
  name the Go engine already used (`rule_engine_error`). Before, it
  propagated out of `PolicyEngine.evaluate()`.
- A file tool that changes or shares data and names its target without a
  path, such as `delete_file(file_id=...)` or
  `share_file(file_id=..., email=...)`, goes to the judge. Before, it was
  allowed at the rule tier on a plain write grant. Same rule in both
  engines. Found by the [ASPI study](research/aspi-study/).

### Changed

- `agentgate-loadgen -compact` prints the summary on one line, for log
  collectors that store each line apart.
- The gateway and console images compile on the build machine's own
  platform and cross-compile for the target, so building amd64 images on an
  arm64 machine no longer runs the Go compiler and npm under emulation.

### Added

- **AgentGate Cloud 0.1**, a web console for the gateway ([cloud/](cloud/)):
  projects, agents with a persistent identity, reusable policies that
  generate the gateway's policy YAML, registered gateway nodes, an
  integration registry, and a live Activity page. React and TypeScript over
  a new management API, `agentgate-cloud` (Go, PostgreSQL), which runs as its
  own process; the gateway does not depend on it. Light and dark themes, a
  command palette (Ctrl K / ⌘K), and decision charts that each come with a
  table of their numbers.
- Gateway decision feed: `GET /v1/decisions` and `GET /v1/decisions/stream`
  (Server-Sent Events). Off by default (`AGENTGATE_DECISION_FEED`), in which
  case the routes do not exist and the decision path is unchanged.
- [`integrations/acs`](integrations/acs/): AgentGate as an Agent Control
  Specification policy, with middleware for Microsoft Agent Framework. A
  replay of the tuned suite as 370 Agent Framework runs gives the same
  outcome as the gateway on all 466 decisions (see RESULTS.md).
- [`deploy/azure`](deploy/azure/): a reference deployment on Azure Container
  Apps, with the judge on an Azure OpenAI model deployment, and
  `docker-compose.cloud.yml` for the same stack locally.
- `agentgate.judges.AnthropicJudge`, a Tier 2 judge on the Anthropic
  Messages API with a response cache, and `protect_all(judge=...)` to use a
  judge backend. Install with the `anthropic` extra. See
  [docs/judges.md](docs/judges.md).
- `agentgate.experimental`: scope derivation and clarification binding.
  Outside the stable API.
- `research/`: the ASPI study, with its own locked environment and an
  offline check of its published numbers.

### Changed

- The source distribution holds the library and its tests only.

### Known gap

- A settings tool that changes a credential whose name hides the term behind
  an underscore, `update_config(key="admin_password")`, gets no red flag in
  the judge prompt. A fix exists in the engine frozen for the ASPI study and
  is not merged; [bench/README.md](bench/README.md) says why.
