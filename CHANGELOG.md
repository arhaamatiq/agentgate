# Changelog

Changes to the Python library and the gateway. Benchmark rounds are recorded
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

### Added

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
