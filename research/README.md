# Research

Studies that test AgentGate on benchmarks it was not built on. They are not
part of the `agentgate-py` package: the package never imports from this
directory, and a study never runs on whatever engine happens to be checked
out.

| Study | Question | Published |
|---|---|---|
| [`aspi-study`](aspi-study/) | Does a firewall on tool calls close the prompt-injection gap that Scale AI's ASPI benchmark finds when an agent asks a clarifying question, and what does it cost in completed tasks? Includes an audit of the benchmark's harness. | 30 November 2026 |
| [`access-autonomy`](access-autonomy/) | How much human supervision do enterprise AI agents need on identity and access workflows without accepting false completions, unauthorized changes or collateral modifications? Includes a Spark/Iceberg/ML pipeline on UCI Amazon Access, a 16-class verifier falsification audit, a 10-seed 100,000-workflow controlled study, a Tenure factorial experiment, and a live 3-model-family panel. | 18 December 2026 |

## What every study here has

- **A pinned engine.** The study's environment installs AgentGate at one
  commit, and its harness refuses to run on any other. A later change to the
  firewall cannot alter what a study measured.
- **Its own environment.** A `pyproject.toml` and lock file in the study's
  folder, separate from the package's.
- **Predictions before runs.** The predictions and the scoring rules are
  committed and tagged before the runs they cover, and results that
  contradict them are reported as such.
- **Numbers that can be checked.** Per-scenario outcomes are committed, and a
  script recomputes the published numbers from them offline. Anything it
  cannot recompute is listed.
- **No data it may not redistribute.** Benchmark data without a licence that
  allows it is fetched from its source and checked against checksums, not
  committed.
