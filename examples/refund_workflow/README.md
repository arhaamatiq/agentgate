# Customer refund workflow (horizontal core evaluation)

Demonstrates and benchmarks `agentgate`, `agentgate.tenure`, and
`agentgate.outcomes` on an unrelated customer billing domain with zero identity
or security-domain code:

- Routine small refunds (`small_refund`) earn autonomy through Tenure once
  independent billing-ledger verification crosses its anytime-valid threshold.
- High-value refunds (`high_value_refund`) remain permanently frozen and
  require explicit human approval.
- Payment-gateway faults (drop-after-commit, drop-before-commit, delayed
  acknowledgements), worker crash/restart recovery from durable SQLite WAL
  ledgers, and 4-way concurrent duplicate webhook deliveries are reconciled
  against authoritative billing state with zero duplicate refunds.
- Cumulative budget caps and unrelated-customer preservation are enforced on
  every task contract.

## 2,000-workflow matched-agent domain evaluation

Running the identical simulated agent across 2,000 billing workflows (with
dropped connections, duplicate webhooks, over-cap requests, and collateral
customer bugs; artifact at `research/access-autonomy/results/refund_domain_eval.json`):

| Condition | Verified completion | Over-cap payouts | Duplicate refunds | Unintended customer mods | Human reviews | Reconciled faults |
|---|---:|---:|---:|---:|---:|---:|
| `static_permissions` | 90.05% (1,801 / 2,000) | 47 | 138 | 18 | 0 | 0 |
| `approval_per_write` | 93.00% (1,860 / 2,000) | 0 | 122 | 0 | 1,887 | 0 |
| `agentgate_verified_tenure` | **99.10%** (1,982 / 2,000) | **0** | **0** | **0** | **517** (-72.6%) | **137** |

Run with no API key:

```bash
python examples/refund_workflow/ledger_app.py
```

Run reliability & concurrency tests:

```bash
pytest tests/test_refund_workflow.py -v
```
