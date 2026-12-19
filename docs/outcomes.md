# Outcomes: task contracts, execution ledger and independent verification

AgentGate decides whether a tool call is allowed. Tenure decides whether a
person must approve it first. `agentgate.outcomes` closes the loop after
dispatch: it tracks what was delegated, reconciles ambiguous downstream
failures, and verifies independently whether the intended outcome actually
happened without unintended side effects.

The core package is domain-independent (`agentgate/outcomes/`, standard library
and Pydantic only). Identity management, billing refunds, ticket triage and
deployments plug into the same contract, ledger and verifier abstractions.

## Five properties of a delegated task

`TaskContract` represents a delegated workflow through five properties:

| Property | Field | What it checks |
|---|---|---|
| Intended outcome | `intended_outcome` | Authoritative post-state matches the requested change |
| Authority | `authority` (`TrustedContext`) | Request provenance and approver token come from a trusted channel, separate from untrusted text or tool output |
| Constraints | `constraints` (`ActionConstraints`) | Hard targets (`allowed_targets`, `forbidden_targets`) and cumulative limits (`max_tool_calls`, `max_mutations`, `max_subjects_touched`, `budget_limit`) |
| Preservation | `preservation` (`PreservationSpec`) | Authoritative pre/post state diff flags any change to unrelated or protected keys |
| Completion | `completion` (`CompletionSpec`) | Includes temporal obligations (for example, a time-bounded grant is `incomplete` until expiration runs and removal is confirmed) |

## Execution ledger and reconciliation

`ExecutionLedger` stores every proposed step in SQLite (WAL mode with busy
timeout for file paths, in-memory for tests) with an idempotency key bound to
`(tool_name, args_sha256)` via atomic `INSERT OR IGNORE` and compare-and-swap
state transitions (`claim_transition`). Reusing an existing `idempotency_key`
with a different tool or arguments raises `IdempotencyConflictError`.

```
PROPOSED -> BLOCKED | HELD | DISPATCHED -> COMMITTED | FAILED | AMBIGUOUS -> RECONCILED
```

When a downstream call times out, drops the connection after dispatch
(`AmbiguousExecutionError`), or leaves a `DISPATCHED` lease behind after a
worker crash or concurrent duplicate delivery, `GovernedExecutor` and
`reconcile_ambiguous` coordinate through the shared ledger and
`StateReader.snapshot()` before acting:

- Concurrent duplicate deliveries observe an active `DISPATCHED` lease and wait
  for the owning worker rather than issuing a second write mid-flight.
- If the intended effect is already present in authoritative state (e.g., after
  a drop-after-commit or crash-after-commit), the step is atomically marked
  `RECONCILED` and no duplicate write is issued.
- If the effect is absent after a connection drop or expired worker lease and a
  safe retry handler is provided, exactly one recovery worker claims the
  transition, retries once, and verifies the post-state.
- Otherwise it leaves the ambiguity explicit for escalation.

## Independent verification and Tenure evidence

`OutcomeVerifier` grades each task against pre- and post-execution snapshots
from `StateReader`, execution-ledger history, temporal completion obligations,
and optional authoritative history callbacks (`history_check`,
`authoritative_history`), never trusting tool `200 OK` replies or agent
self-reports. When a run claims completion despite failing authoritative checks,
the report records explicit `contradictions`.

`GovernedExecutor` composes `PolicyEngine`, `CumulativeGuard`, `Certifier`
(Tenure), an optional monotonic `risk_scorer` (which can only force `HOLD`,
never override a block or bypass supervision), `ExecutionLedger` and
`OutcomeVerifier`:

- Human-corrected runs (`ApprovalDecision(human_corrected=True)`) never enter
  Tenure's evidence stream: they measure the reviewer, not the agent.
- Observation IDs are deduplicated in the ledger (`task_observations`), so
  retrying a task cannot create extra Tenure observations.
- Random post-graduation audits are selected deterministically from the
  observation ID (`should_audit`), independent of call arguments or outcome.

## Examples

- **Billing refunds (horizontal core check):** [`examples/refund_workflow/`](../examples/refund_workflow/)
  demonstrates cumulative budget caps, dropped payment-gateway reconciliation,
  crash/restart and concurrent duplicate-delivery recovery, unrelated-customer
  preservation, Tenure graduation, and a 2,000-workflow matched-agent domain
  evaluation with zero security-domain code.
- **Enterprise identity workflows:** [`research/access-autonomy/`](../research/access-autonomy/)
  evaluates this architecture across 10 seeds &times; 10,000 matched-agent IAM
  workflows (100,000 workflows/condition), a strictly leak-free UCI Amazon
  Access Spark/Iceberg/ML pipeline, a 16-class verifier falsification and 10k empty-execution
  audit, a 360-cell &times; 30-seed Tenure factorial experiment, and a live
  3-model-family tool-calling panel.
