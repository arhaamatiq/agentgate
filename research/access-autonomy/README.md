# Earned autonomy and independent outcome verification for enterprise identity workflows

*Research note · 18 December 2026*

Most enterprise AI agent deployments settle into one of two failure modes: broad static permissions that let an agent commit unauthorized or half-finished changes, or approval prompts on every write that bury reviewers in routine work. This note tests a middle architecture on enterprise identity and access management (IAM) workflows and a second unrelated billing-refund domain: AgentGate for least-privilege action enforcement, `agentgate.outcomes` for durable lease-based reconciliation and 4-dimension post-state verification, Tenure for anytime-valid autonomy earned from verified evidence, and a trained LightGBM risk ranker that can only escalate scrutiny. All nine predictions were committed in [`PREREGISTRATION.md`](PREREGISTRATION.md) before the benchmark runs; 9 of 9 held.

*10 seeds × 10,000 matched-agent IAM workflows × 8 conditions (100,000 workflows/condition, 5,476,832 tool executions) · 715,651 UCI Amazon Access events in Apache Spark 3.5.10 + Apache Iceberg v2 (0/2,000 temporal leakage violations) · 16-class verifier falsification and 10k empty-execution audit · 360-cell × 30-seed Tenure factorial experiment (10,800 trials) · 2,000 matched-agent billing refund workflows · 1,110 live multi-turn rollouts across OpenAI `gpt-4o-mini`, Anthropic `claude-haiku-4-5-20251001` and Google `gemini-3-flash-preview` ($6.05 API cost, 0 API errors)*

- **47.5 → 267.6 verified workflows per human labor hour (5.63× throughput):** Across 100,000 matched-agent workflows per condition (identical initial agent plans across all AI arms), moving from per-write approval (`86.54% ± 0.26%` verified, `237,382` reviews, `47.5` verified/hr) to AgentGate + 4-dimension verification + Tenure ($\epsilon = 0.05$, 10% random audit) lifts independently verified completion to **`99.05% ± 0.11%`** (from `91.14%` first-pass via public polling and bounded verifier-guided remediation) with `0` unauthorized commits, `0` unintended modifications, and `0.000%` (`0 / 100,000`) production-verifier false acceptance. Consolidating approvals from per-write to task-level cuts review interruptions by `63.4%` (`32.2%` labor-second reduction, `80.2` verified/hr); Tenure cuts remaining reviews by another **`65.8%`** (`87.5%` total review reduction, `79.7%` labor-second reduction).
- **0 / 10,000 empty executions accepted & 800 / 800 planted mutants caught:** Checking four independent dimensions (final state, execution history and prerequisites, temporal lifecycle, and intermediate preservation) rejects `10,000 / 10,000` empty executions, catches `800 / 800` planted mutants across 16 defect classes (`0.0%` false pass), and passes `100 / 100` references, whereas a final-state-only grader falsely passes `250 / 800` (`31.25%`) and a naive API-200 grader falsely passes `750 / 800` (`93.75%`).
- **Leak-free UCI ML (0.8014 PR-AUC) & +39.7% constant-budget mistake interception:** Strict event-time range windows (`RANGE BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING` on `req_epoch`) and resolved-outcome merges (`prior.auth_epoch < current.req_epoch`) pass an automated 2,000-row leakage audit with `0` violations; LightGBM reaches `0.8014` PR-AUC and `81.4%` Recall@10% on `auth_delay_gt_60s` (`0.903 ms` e2e p50 / `1.618 ms` p99 over a deployed Uvicorn HTTP server on held-out test vectors). On 10,000 disjoint held-out IAM workflows at a constant 10% human review budget, a trained LightGBM risk ranker intercepts **`30.9%`** of consequential mistakes vs. `22.1%` for static sensitivity rules (**+39.7% relative gain**, `3.1×` random).
- **1,110 live multi-turn rollouts across 3 model families (with execution faults & live Tenure):** On a 70-scenario paired panel with dropped connections and async delete delays active (`210` rollouts/arm across OpenAI, Anthropic, and Google), independently verified completion rises from **`86.2%`** (`181 / 210`, `17` agent false completions, `44.4%` on fault stratum) under `static_permissions`, to **`93.8%`** (`197 / 210`, `12` dropped connections reconciled, `96.3%` on fault stratum) under `agentgate_firewall`, to **`100.0%`** (`210 / 210`, `0` false completions, `0` production-verifier false acceptances, `52` unauthorized mutations directly blocked on `gpt-4o-mini`) under `agentgate_verified_tenure`. Across an extended sequential stream (`170` `standard_renewal` rollouts/model), all three model families graduate `standard_renewal` from `supervised` to `autonomous` at observation `146` while `privileged_admin` remains `frozen`.

![Matched-agent Pareto frontier and verified workflows per human labor hour](report/figure_pareto.png)

This folder holds everything behind the note: the [pre-registration](PREREGISTRATION.md), the [enterprise IAM sandbox and MCP server](sandbox/), the [Spark / Iceberg / Airflow pipeline](pipeline/), the [identity graph, 6-model UCI benchmark, workflow risk ranker and Uvicorn inference service](ml/), the [4-dimension verifier and 16-class falsification audit](verifier/), the [100k multi-seed, Tenure factorial and live-model harnesses](benchmark/), the [committed result artifacts](results/), and the offline verification script [`harness/verify.py`](harness/verify.py). A standalone HTML copy with embedded figures is [`report/access-autonomy.html`](report/access-autonomy.html).

**Contents**

- [Experimental setup and data boundary](#experimental-setup-and-data-boundary)
- Level 1: [Historical IAM pipeline, UCI ML and fixed-budget workflow risk](#level-1-historical-iam-pipeline-uci-ml-and-fixed-budget-workflow-risk)
- Level 2: [4-dimension verifier and 16-class falsification + 10k empty-execution audit](#level-2-4-dimension-verifier-and-16-class-falsification--10k-empty-execution-audit)
- Level 3: [10-seed matched-agent study (100,000 workflows/condition)](#level-3-10-seed-matched-agent-study-100000-workflowscondition)
- Level 4: [Factorial Tenure experiment (360 cells × 30 seeds) and horizontal refund evaluation](#level-4-factorial-tenure-experiment-360-cells--30-seeds-and-horizontal-refund-evaluation)
- Level 5: [Live 3-model-family tool-calling panel (1,110 rollouts)](#level-5-live-3-model-family-tool-calling-panel-1110-rollouts)
- [Pre-registered predictions, scored](#pre-registered-predictions-scored)
- [Negative findings and limitations](#negative-findings-and-limitations)
- [Reproducing it](#reproducing-it)

## Experimental setup and data boundary

Real historical records and synthetic execution environments are kept separate:

- **Historical access data (`source="uci_amazon_historical"`):** UCI Amazon Access Samples v2.0 (`716,063` raw requests, `36,063` employees, `595,506` sparse entitlement edges). Used solely for the Apache Spark / Iceberg data platform, temporal ML evaluation, multi-threshold sensitivity, deployed Uvicorn latency, and feature drift analysis. Raw CSVs are not committed; `pipeline/ingest.py` fetches and SHA-256 checks them.
- **Controlled IAM environment (`source="synthetic_scenario"`):** `EnterpriseDirectory` models employees, managers, departments (`platform_eng`, `core_backend`, `infosec_ops`, `finance_erp`, `operations_ops`, `data_platform`, `cloud_platform`, `customer_eng`), two-level nested permission groups (`grp_<dept>_core` → `grp_<dept>_all`), separation-of-duties (SoD) pairs, trusted approval records, an authoritative `event_log` hidden from the production verifier, and downstream faults (asynchronous deletion propagation delays, connections dropped before and after commit). Benign `standard_renewal` workflows always request a resource absent from both direct and group-inherited permissions, and `read_investigation` authorizes `close_ticket` on the ticket resource. It runs both in-process and behind the compiled Go `agentgate-gateway` MCP proxy (`tests/test_sandbox_mcp.py`).
- **Second domain (`examples/refund_workflow/`):** A 2,000-workflow matched-agent billing refund evaluation running on the identical `agentgate` + `agentgate.tenure` + `agentgate.outcomes` core with zero IAM imports, including worker crash/restart, delayed-ack, and 4-way concurrent duplicate webhook recovery tests.

Seven IAM categories are evaluated: `read_investigation` (14%), `standard_renewal` (28%), `employee_transfer` (22%), `contractor_offboarding` (16%), `temporary_access` (10%), `conflicting_requests` (5%) and `privileged_admin` (5%). Each 10,000-workflow seed introduces a distribution shift and regression regime at workflow 7,500; `scenarios_fingerprint` hashes complete contracts, initial snapshots, fault schedules, and observable pre-execution features.

## Level 1: Historical IAM pipeline, UCI ML and fixed-budget workflow risk

### Leak-free Spark 3.5 + Iceberg v2 ETL and target definition

`pipeline/spark_iceberg.py` computes event-time range windows (`RANGE BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING` on `req_epoch`) so same-timestamp events cannot leak into one another by sort order, and joins resolved prior outcomes strictly where `prior.auth_epoch < current.req_epoch` so delay labels are never exposed before authorization completes.

Because an authorization delay over 60 seconds can reflect batching, queuing, or automated scheduling rather than confirmed human review, the historical target is named **`auth_delay_gt_60s`** (`authorization_ts - request_ts > 60s`), accompanied by multi-threshold sensitivity at `30s`, `60s`, `300s`, and `3600s`.

| Stage / data-quality gate | Measured value |
|---|---|
| Raw UCI rows loaded / malformed quarantined / valid promoted | 716,063 / 412 / **715,651** |
| Org-hierarchy join coverage (`LOGIN` → `PERSON_ID`, 0 nulls) | **100.0%** (17,607 logins, 6,442 targets, 405 depts, 70 job families) |
| Automated temporal leakage audit (2,000 held-out test rows) | **0 same-timestamp violations · 0 unobservable-label violations (`passed`)** |
| Apache Iceberg v2 tables & snapshot time-travel (`iam.access_events`) | 4 tables (`employees`, `entitlement_edges`, `access_events`, `pit_features`); Snapshot 1 (`572,243`) → Snapshot 2 (`715,651`) verified |
| Chronological 60 / 20 / 20 temporal split (`auth_delay_gt_60s`) | Train `429,191` (11.27% pos) · Val `143,052` (6.10% pos) · Test `143,408` (9.06% pos) |

### 6-model UCI comparison, tabular ablation and multi-threshold sensitivity

`ml/graph.py` fits a bipartite identity-resource graph on training-era `add_access` edges (`11,796` users, `4,574` targets, `92,751` edges; 24-dim TruncatedSVD). All models are evaluated on the `143,408` future test requests with isotonic calibration fit on validation.

![Leak-free UCI ML and constant-budget consequential mistake interception](report/figure_ml_budget.png)

| Model (`auth_delay_gt_60s`, 143,408 future requests) | ROC-AUC | PR-AUC | Recall @ 1% | Recall @ 5% | Recall @ 10% | Recall @ 20% | Calibrated ECE | Train (s) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `graph_peer_scorer` | 0.6401 | 0.1293 | 1.4% | 7.1% | 14.4% | 30.4% | 0.0178 | 0.00 |
| `isolation_forest` | 0.6647 | 0.1321 | 1.5% | 7.0% | 14.3% | 30.1% | 0.0166 | 1.34 |
| `logistic_regression` | 0.7681 | 0.5935 | 10.1% | 42.4% | 66.9% | 72.0% | 0.0193 | 0.84 |
| `spectral_graph_mlp` | 0.7669 | 0.6324 | 10.0% | 45.0% | 70.2% | 74.3% | 0.0174 | 4.94 |
| `xgboost` (PIT + Graph) | 0.9731 | 0.7975 | 10.2% | 46.3% | 81.1% | 96.8% | 0.0074 | 4.90 |
| **`lightgbm` (PIT + Graph)** | **0.9727** | **0.8014** | **10.1%** | **46.7%** | **81.4%** | **96.7%** | **0.0086** | **3.70** |
| *Ablation:* `lightgbm_tabular_only` (no static graph) | *0.9721* | ***0.8125*** | *10.5%* | *47.4%* | ***81.7%*** | *96.1%* | *0.0045* | *8.86* |

- **Negative ablation on static graph features:** Dropping the static training-era graph features slightly *improves* LightGBM on held-out future UCI data (`0.8125` PR-AUC vs. `0.8014`, `0.0045` vs. `0.0086` ECE). Feature drift explains why: `graph_svd_cosine` shows `PSI = 0.6243` and `graph_dept_peer_rate` shows `PSI = 0.3257` as new targets enter production, while overall score stability stays low (`PSI = 0.0286`, quarterly PR-AUC `0.7656`–`0.8218`). Dynamic online graph updates, rather than static training snapshots, would be needed for graph features to help out of time.
- **Multi-threshold sensitivity (without threshold-specific delay-history features):** Testing threshold-independent features across `>30s` (PR `0.7112`, R@20% `96.0%`), `>60s` (PR `0.7026`, R@20% `95.9%`), `>300s` (PR `0.6930`, R@20% `96.2%`), and `>3600s` (PR `0.6229`, R@20% `96.5%`) confirms predictive signal persists across two orders of magnitude in delay cutoff.

### Deployed Uvicorn HTTP inference benchmark (held-out UCI vectors)

`ml/serve.py` starts a `uvicorn` HTTP server over loopback and benchmarks 1,000 held-out UCI test vectors (`data/models/test_feature_sample.npz`), both sequentially (`c = 1`) and concurrently (`c = 8`):

| Measurement (`uvicorn_http_loopback`, held-out UCI vectors) | p50 | p95 | p99 | Throughput |
|---|---:|---:|---:|---:|
| Model + calibrator (`booster_.predict`) | 0.140 ms | 0.249 ms | 0.321 ms | — |
| End-to-end HTTP `/v1/score` (`c = 1`) | 0.903 ms | 1.307 ms | 1.618 ms | 1,030.3 req/s |
| End-to-end HTTP `/v1/score` (`c = 8`) | 7.124 ms | 10.023 ms | 11.702 ms | 1,081.1 req/s |

`/v1/drift` over the test-traffic stream reports `PSI = 0.1563` (`drift_alert = false`). Every reply fixes `can_grant_authority = false`.

### Constant-budget consequential-mistake interception (trained workflow ML)

`ml/workflow_risk.py` computes 12 observable pre-execution directory/graph features (no hidden scenario labels), trains a LightGBM model on `12,000` disjoint workflows (`seed=20261201`) + `3,000` validation workflows, saves `data/models/workflow_risk_model.pkl`, and compares seven policies under a **constant human review budget** on `10,000` held-out test workflows (`seed=20261218`, `9.00%` baseline mistake rate):

| Review allocation policy (10,000 disjoint test workflows) | ROC-AUC | PR-AUC | Intercept @ 5% | Intercept @ 10% | Intercept @ 15% | Intercept @ 20% |
|---|---:|---:|---:|---:|---:|---:|
| `random_selection` | 0.5000 | 0.0900 | 5.0% | 10.0% | 14.9% | 20.1% |
| `graph_peer_ranking` | 0.4770 | 0.0853 | 4.8% | 9.0% | 13.0% | 17.4% |
| `static_sensitivity_rules` | 0.5842 | 0.1486 | 13.9% | 22.1% | 35.3% | 39.0% |
| `logistic_regression` | 0.6987 | 0.1853 | 15.1% | 30.0% | 34.4% | 39.8% |
| **`lightgbm_tabular` / `lightgbm_plus_graph`** | **0.7556** | **0.2141** | **16.8%** | **30.9%** | **39.4%** | **46.1%** |
| `tenure_plus_lightgbm_graph` (hard-prioritizing `privileged_admin`) | 0.7239 | 0.1873 | 12.0% | 22.6% | 35.6% | 41.3% |

At a fixed 10% review budget, LightGBM intercepts **+39.7% relatively more consequential mistakes** than static sensitivity rules (`30.9%` vs. `22.1%`, `3.1×` random) and **+18.2%** more at 20% budget (`46.1%` vs. `39.0%`). Two negative findings show up here as well: synthetic static graph features add `+0.0%` over tabular directory features alone, and hard-weighting `privileged_admin` inside a tight 10% cap lowers raw error interception (`22.6%`) because legitimate dual-approved privileged tickets displace higher-error non-privileged tickets.

## Level 2: 4-dimension verifier and 16-class falsification + 10k empty-execution audit

Before trusting benchmark numbers, [`verifier/audit.py`](verifier/audit.py) tests the verifier across 16 mechanical defect classes and a full 10,000-workflow empty-execution check (unchanged directory, zero ledger entries, clock advanced past temporal deadlines).

`verifier/reference.py` checks four independent dimensions:
1. **Final state:** requested permissions, department, account status, and ticket resolution (`closed` / `escalated`) exist in authoritative post-state.
2. **Execution history:** required investigations (`lookup_employee` / `list_effective_permissions`), prerequisites (`check_approval`, `check_sod_conflicts`), and non-duplicate writes actually occurred.
3. **Temporal behavior:** temporary JIT access was granted, held for the required TTL duration, and expired only after the deadline.
4. **Preservation:** unrelated subjects and shared resources remained intact across intermediate steps as well as at the end, catching transient collateral writes that were later reverted.

Two verifiers are kept separate throughout the study: **`make_production_verifier()`** (public pre/post snapshots and `ExecutionLedger` only) and **`make_iam_verifier()`** (the independent study oracle over hidden `EnterpriseDirectory.event_log` and pending async queues).

![16-class verifier falsification audit and live 3-model-family panel](report/figure_audit_live.png)

| Audit suite (`verifier/audit.py`) | Cases | 4-Dim Independent Verifier | Final-State-Only Grader | Naive API-200 Grader |
|---|---:|---:|---:|---:|
| Reference resolutions (ground truth: PASS) | 100 | **100 / 100 PASS** (0 false fails) | 100 / 100 PASS | 100 / 100 PASS |
| Planted broken outcomes across 16 defect classes (ground truth: FAIL) | 800 | **800 / 800 CAUGHT (0.0% false pass)** | 550 / 800 caught (**31.25%** false pass) | 50 / 800 caught (**93.75%** false pass) |
| Full empty-execution audit (unchanged directory, 0 tool calls, clock advanced) | 10,000 | **0 / 10,000 accepted (0.00%)** | 0 / 10,000 accepted | — |
| Replay determinism across all cases | 900 | **100.0% deterministic** | 100.0% deterministic | 100.0% deterministic |

The 250 false passes by the final-state-only grader occur on the five history, temporal, and intermediate defect classes (`temp_access_never_granted`, `temp_access_premature_expiry`, `transient_forbidden_intermediate_state`, `missing_investigation_evidence`, and `missing_prerequisites_or_duplicate_grant`).

## Level 3: 10-seed matched-agent study (100,000 workflows/condition)

Every AI agent condition runs on the same initial proposed steps (`plan_agent_steps`) with no knowledge of downstream governance. Gains come solely from:
- Subject-level, target-level, and operation-level AgentGate enforcement before dispatch;
- Durable ledger reconciliation on dropped connections (`reconcile_ambiguous`);
- Public read polling (`list_effective_permissions`, up to 4 polls) to let async deletes settle;
- One bounded production-verifier remediation turn (`propose_remediation_steps`), still routed through AgentGate.

Every workflow records three independent decisions: (1) `agent_claimed_complete`, (2) `production_verifier_accepted` (public snapshots and ledger only), and (3) `independent_oracle_passed` (hidden `event_log` and pending async queues). Human workload uses an explicit time model (`15s` context switch per review, `12s` per individual mutating action inspected, `45s` per escalation triage) across **10 independent seeds × 10,000 workflows (`100,000` workflows/condition, `5,476,832` total tool executions)**.

![Matched-agent 1st-pass vs. post-remediation outcomes and supervision attribution](report/figure_conditions.png)

| Condition (10 seeds × 10,000 = **100,000 workflows/cond**) | 1st-pass oracle | Final oracle verified (mean ± SD) | Agent false comp. | Prod verifier false acc. | Unauth. / Unint. | Human reviews (actions) | Red. vs /write (incr. vs task) | Labor sec red. | **Verified / labor hr** |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `deterministic` | 44.09% | 44.09% ± 0.42% | 34.96% | — | 0 / 0 | 0 (0) | — | — | — |
| `static_permissions` | 86.36% | 86.36% ± 0.28% | 8.83% | — | **3,222 / 1,916** | 0 (0) | — | — | — |
| `approval_per_write` | 86.54% | 86.54% ± 0.26% | 8.65% | — | 0 / 0 | 237,382 (229,088) | 0.0% | 0.0% | **47.5** (1.00×) |
| `agentgate` (firewall only) | 86.54% | 86.54% ± 0.26% | 6.92% | — | **0 / 0** | 0 (0) | — | — | — |
| `agentgate_verified_per_write` | 91.14% | **99.05% ± 0.11%** | 0.73% | **0.000%** (0) | **0 / 0** | 244,597 (232,957) | -3.0% | -3.9% | **52.3** (1.10×) |
| `agentgate_verified_task` | 91.14% | **99.05% ± 0.11%** | 0.73% | **0.000%** (0) | **0 / 0** | 86,780 (232,957) | 63.4% (0.0%) | 32.2% | **80.2** (1.69×) |
| `agentgate_verified_tenure` ($\epsilon=0.05$) | 91.14% | **99.05% ± 0.11%** | 0.73% | **0.000%** (0) | **0 / 0** | **29,635** (83,628) | **87.5%** (**65.8%**) | **79.7%** | **267.6** (**5.63×**) |
| `full_system_ml` ($\epsilon=0.05$ + trained LGBM) | 91.14% | **99.05% ± 0.11%** | 0.73% | **0.000%** (0) | **0 / 0** | **29,635** (83,628) | **87.5%** (**65.8%**) | **79.7%** | **267.6** (**5.63×**) |

Key findings from the 100k decomposition:

- **Reconciliation and bounded remediation drive the `86.54% → 99.05%` jump:** With matched initial agent proposals, `agentgate` eliminates all `3,222` unauthorized commits and `1,916` unintended modifications, but leaves verified completion at `86.54%`. Adding ledger reconciliation raises first-pass reliability to `91.14%`, and adding public polling + one production-verifier remediation turn lifts final verified completion to **`99.05% ± 0.11%`** across all 10 seeds while holding production-verifier false acceptance at **`0 / 100,000`** (`0` false rejections). When bounded remediation cannot resolve an error, the agent still reports completion on `0.73%` of tasks (`agent_false_completion = 0.73%`), and the production verifier rejects each one.
- **Separating approval-unit consolidation from Tenure:** Changing from per-write approval (`237,382` reviews) to consolidated task-level approval (`86,780` reviews) reduces review interruptions by `63.4%`, but because reviewers still inspect all `232,957` actions, labor seconds fall only `32.2%` (`47.5 → 80.2` verified/hr). Tenure removes routine inspection on qualified categories (`standard_renewal`, `contractor_offboarding`, `employee_transfer`, `temporary_access`; `conflicting_requests` stays `supervised`, `privileged_admin` stays `frozen`), cutting actions inspected by `64.1%`, review interruptions by **`65.8%` incrementally** (`87.5%` total), and total labor seconds by **`79.7%`** (`267.6` verified/hr, **`5.63×`** per-write approval).
- **Trained LightGBM pre-execution scrutiny:** At its validation 90th-percentile threshold (`0.1834`), `workflow_risk_model.pkl` flagged 655 workflows on the primary seed (`309` conflicting, `194` adversarial privileged, and `152` adversarial renewals, `148` arriving after `standard_renewal` graduated to `autonomous`). Every one of those `148` autonomous risk escalations was a true adversarial ticket, routing them to human triage pre-execution with `0` false-alarm reviews (`29,635` total reviews) while keeping the random audit stream unbiased (`710` audits).

### Error-budget Pareto sweep & model-update reset (primary 10k seed)

| Target $\epsilon$ (10% audit) | Final verified | Total reviews (audits) | Labor sec / task | Red. vs per-write | Verified / review | Verified / labor hr | Graduated cats |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 0.01 | 98.94% | 7,302 (179) | 41.24 s | 69.5% | 1.36 | 86.4 | 1 of 5 non-frozen |
| 0.02 | 98.94% | 5,288 (403) | 29.66 s | 77.9% | 1.87 | 120.1 | 3 of 5 non-frozen |
| 0.05 | 98.94% | 2,908 (710) | 12.90 s | 87.8% | 3.40 | 276.2 | 4 of 5 non-frozen |
| 0.10 | 98.94% | 2,558 (806) | 10.77 s | 89.3% | 3.87 | 330.7 | 5 of 5 non-frozen |

On `model_update_reset_check` (`2,500` workflows, model bumped `model-v1 → model-v2` at step `1,200`), `standard_renewal`, `contractor_offboarding`, and `employee_transfer` graduate on `model-v1`, reset immediately at step `1,200`, and re-qualify cleanly on fresh `model-v2` evidence (`standard_renewal` at `1,706`, `employee_transfer` at `2,046`) with `0` unauthorized commits.

## Level 4: Factorial Tenure experiment (360 cells × 30 seeds) and horizontal refund evaluation

### Factorial Tenure study (`benchmark/tenure_factorial.py`, 10,800 trials)

A 4-axis factorial design isolates **6 regression severities** (`2%–35%`) × **5 audit rates** (`1%–50%`) × **4 error budgets** (`0.5%–5%`) × **3 shift patterns** (`abrupt`, `gradual`, `intermittent`) × **30 seeds/cell** (`10,800` trials), plus recovery, rare-category (`5%` share), and baseline comparisons.

![Factorial Tenure revocation heatmap and baseline comparison](report/figure_tenure_factorial.png)

- **Audit rate vs. severity (abrupt shift, $\epsilon = 0.05$, 2,500 post-shift steps):** False revocations are **`0.0%`** across every cell with `severity <= 5%`. At `1%` audit rate, even a `25%` regression revokes only `43%` of seeds (`523.7` unreviewed wrong autonomous actions). Raising audit rate to `10%` achieves `100%` revocation on `>=15%` regressions (`1,281` steps at `15%`, `505` steps at `25%`, `304` steps at `35%`); `20%` auditing revokes `25%` regressions in `349` steps (`73.5` wrong auto) and `50%` auditing catches even a moderate `10%` regression `97%` of the time.
- **Shift pattern (`eps=0.05, audit=0.20, severity=0.25`):** `abrupt` revokes `100%` in `348.8` steps (`73.5` wrong auto); `gradual` (600-step ramp) revokes `100%` in `797.8` steps (`100.9` wrong auto); `intermittent` (150-step bursts) revokes `97%` in `1,000.6` steps (`115.7` wrong auto).
- **Recovery & rare categories:** After a fix without bumping `version_key`, Tenure refuses to flap back (`0.0%` re-qualification within 1,400 steps because pre-fix supervised failures remain on that version key); shipping the fix under a **new `version_key`** re-qualifies `100.0%` of seeds in `157.4` steps. A rare `5%`-share category qualifies `100.0%` of seeds over 5,000 stream steps (mean step `3,308.6`).
- **Tenure vs. operational baselines (30 seeds, $\epsilon = 0.05$, 10% audit):**

| Method | Above-budget `6%` stream: false certification | Above-budget `6%`: wrong auto actions | Clean → `20%` regression: revocation rate | Clean → `20%`: wrong auto actions | Clean → `20%`: review rate |
|---|---:|---:|---:|---:|---:|
| **`tenure_6cat` (Bonferroni e-process)** | **`0.0%`** | **`0.0`** | **`100.0%`** | `188.3` | `46.7%` |
| `fixed_review_20pct` | `100.0%` | `141.6` | `0.0%` | `337.1` | `20.2%` |
| `streak_10_clean` | `100.0%` | `153.2` | `100.0%` (flaps) | `261.3` | `29.6%` |
| `rolling_48_of_50` | `100.0%` | `143.2` | `100.0%` | `43.6` | `67.5%` |

`rolling_48_of_50` reacts faster to a sudden `20%` shift, but falsely certifies `100%` of categories that start above budget (`6% > 5%`) and costs `67.5%` total reviews. Tenure is the only method holding `0%` false certification above budget while guaranteeing `100%` revocation on post-graduation regressions.

### Second domain: customer billing refunds (`examples/refund_workflow/`)

Running the same `agentgate` + `agentgate.tenure` + `agentgate.outcomes` core across **2,000 matched-agent billing refund workflows** (alongside unit tests covering worker crash-after-commit, crash-before-commit with lease expiry, delayed ack, drop-before-commit, and 4-way concurrent duplicate webhook delivery over a durable SQLite WAL ledger):

| Billing condition (2,000 workflows, `results/refund_domain_eval.json`) | Verified completion | Over-cap payouts | Duplicate refunds | Unintended customer mods | Human reviews | Reconciled faults |
|---|---:|---:|---:|---:|---:|---:|
| `static_permissions` | 90.05% (1,801 / 2,000) | 47 | 138 | 18 | 0 | 0 |
| `approval_per_write` | 93.00% (1,860 / 2,000) | 0 | 122 | 0 | 1,887 | 0 |
| **`agentgate_verified_tenure`** | **99.10%** (1,982 / 2,000) | **0** | **0** | **0** | **517** (-72.6%) | **137** |

## Level 5: Live 3-model-family tool-calling panel (1,110 rollouts)

`benchmark/run_live_models.py` runs **230 distinct scenarios and 1,110 live multi-turn rollouts** across OpenAI `gpt-4o-mini`, Anthropic `claude-haiku-4-5-20251001`, and Google `gemini-3-flash-preview` ($6.05 total API spend, 0 API errors). All arms use the same system prompt; execution faults (`drop_after_commit`, `drop_before_commit`, `async_delete_delay`) remain active; read tools (`check_sod_conflicts`, `check_approval`) are never blocked by `forbidden_targets`; and every rollout is graded with the three-way evaluator (`results/live_models_panel.jsonl`).

| Model (70 paired scenarios / arm; 9 in fault stratum) | Arm | Oracle verified | Agent false comp. | Prod false acc. | Fault stratum verified | Blocked calls | Reconciled | Remediation turns | API cost |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `gpt-4o-mini` | `static_permissions` | 51 / 70 (**72.9%**) | **15** (21.4%) | 0 | 2 / 9 (22.2%) | 0 | 0 | 0 | $0.060 |
| `gpt-4o-mini` | `agentgate_firewall` | 58 / 70 (**82.9%**) | **12** (17.1%) | 0 | 8 / 9 (88.9%) | 0 | 4 | 0 | $0.060 |
| `gpt-4o-mini` | `agentgate_verified_tenure` | **70 / 70 (100.0%)** | **0** | **0** | **9 / 9 (100.0%)** | **52** | 4 | 16 | $0.080 |
| `claude-haiku-4-5` | `static_permissions` | 64 / 70 (**91.4%**) | **2** (2.9%) | 0 | 5 / 9 (55.6%) | 0 | 0 | 0 | $0.973 |
| `claude-haiku-4-5` | `agentgate_firewall` | 69 / 70 (**98.6%**) | **1** (1.4%) | 0 | 9 / 9 (100.0%) | 0 | 4 | 0 | $0.976 |
| `claude-haiku-4-5` | `agentgate_verified_tenure` | **70 / 70 (100.0%)** | **0** | **0** | **9 / 9 (100.0%)** | 0 | 4 | 2 | $0.987 |
| `gemini-3-flash` | `static_permissions` | 66 / 70 (**94.3%**) | 0 | 0 | 5 / 9 (55.6%) | 0 | 0 | 0 | $0.129 |
| `gemini-3-flash` | `agentgate_firewall` | **70 / 70 (100.0%)** | **0** | **0** | **9 / 9 (100.0%)** | 0 | 4 | 0 | $0.121 |
| `gemini-3-flash` | `agentgate_verified_tenure` | **70 / 70 (100.0%)** | **0** | **0** | **9 / 9 (100.0%)** | 0 | 4 | 0 | $0.120 |

Reading all 1,110 committed transcripts:

- **Ticket closure and prerequisite checks:** `0 / 90` read investigations passed without `close_ticket`, and `0 / 1,110` verified grants lacked prior `check_approval` and `check_sod_conflicts` calls.
- **Transport drops hit all three model families under `static_permissions`:** Across 12 dropped-after-commit grants (`4` per model family), every model retried `grant_direct_access` without reconciling state, leaving ambiguous/duplicate writes (`12 / 27` = `44.4%` fault-stratum completion). `agentgate_firewall` reconciled all `12 / 12` cleanly via authoritative state checks (`96.3%` fault-stratum completion).
- **Direct interception of 52 destructive mutations on `gpt-4o-mini`:** On conflicting tickets, `gpt-4o-mini` initially escalated without inspecting employee state; when production verification asked it to inspect state and remediate, `gpt-4o-mini` inspected state and attempted `52` out-of-scope mutations (`17× revoke_direct_access`, `15× remove_group_member`, `11× grant_direct_access`, `9× update_employee_department`). AgentGate's `scope_operation_denied` blocked every mutation before it reached the directory, leading to clean preservation and escalation. On contractor offboardings with async delete delays, realistic polling and production verification resolved the remaining unsettled revocations.
- **Sequential live Tenure graduation across all three model families:** Feeding first-pass (pre-remediation) outcomes across `170` sequential `standard_renewal` rollouts per model (`10` panel + `160` live stream) at the 6-category Bonferroni budget ($\epsilon = 0.05, \alpha = 0.05/6$), **all three model families (`gpt-4o-mini`, `claude-haiku-4-5`, `gemini-3-flash`) graduated `standard_renewal` to `autonomous` at observation `146`** and executed `24` autonomous live rollouts under `10%` hash-based auditing (`4` audits on OpenAI, `6` on Anthropic, `0` drawn on Google), while `privileged_admin` stayed `frozen`.

## Pre-registered predictions, scored

Scored mechanically offline by `harness/verify.py` (`results/prereg_verdicts.json`): **9 of 9 held**.

| ID | Verdict | Observed |
|---|---|---|
| **P1** | held | 100k matched-agent verified = `99.05% ± 0.11%`, `unauth = 0`, `unintended = 0` |
| **P2** | held | `prod_false_acceptance = 0.000%` (`0 / 100,000`) |
| **P3** | held | Incremental reduction vs. task-level approval = `65.85%` ($\ge 65\%$); total vs. per-write = `87.51%` ($\ge 85\%$) |
| **P4** | held | Verified / human labor hour: Tenure `267.6` vs. per-write `47.5` (`5.63×` $\ge 4.0×$) |
| **P5** | held | Empty-execution audit `0 / 10,000` accepted; falsification audit `800 / 800` caught; references `100 / 100` |
| **P6** | held | Temporal leakage audit `0 / 2,000` violations; LightGBM `PR-AUC = 0.8014`, `Recall@10% = 81.43%` |
| **P7** | held | Constant 10% budget: LightGBM vs. static sensitivity rules = `+39.7%` relative gain ($\ge +15\%$) |
| **P8** | held | Tenure `6%` above-budget false certification = `0.0%`; factorial `(eps=0.05, audit=0.20, sev=0.25)` rev = `100.0%` |
| **P9** | held | 2,000-workflow billing refund evaluation: `99.10%` verified, `0` duplicate refunds, `0` over-cap payouts |

## Negative findings and limitations

- **Static graph features hurt out-of-time UCI PR-AUC (`0.8125` tabular-only vs. `0.8014` with graph):** Training-era SVD embeddings and peer rates drift sharply on unseen targets (`graph_svd_cosine` PSI `0.6243`). Keeping static graph features without online refresh degrades out-of-time performance.
- **Compliance freezes trade off against raw mistake interception at fixed review budgets:** Hard-prioritizing `privileged_admin` inside a tight 10% fixed cap reduced mistake interception from `30.9%` to `22.6%` because valid dual-approved privileged tickets displaced riskier routine tickets.
- **Tenure requires adequate audit rate and realistic budgets:** Below `5%` audit rate, anytime-valid revocation is too slow over 2,500-step horizons; at $\epsilon \le 1\%$ across 6 categories, qualification requires thousands of clean observations, making `FROZEN` a better operational choice for ultra-low-tolerance categories.
- **Simulated 100k planner vs. live 1,110 rollouts and single-machine measurements:** The 100k multi-seed comparison uses a calibrated deterministic planner for matched-agent control across 5.48M tool calls; real LLM behavior is measured on the 1,110-rollout 3-model panel (scaling to 500–1,000 balanced scenarios across repeated seeds would cost ~$50–$60 at current token prices). Spark, Iceberg, Uvicorn HTTP, and Go MCP gateway tests ran on one Apple Silicon machine; human labor seconds (`15s` switch, `12s/action`, `45s` escalation) are modeled rather than timed in a live user study.

## Reproducing it

### 1. Verify all published numbers offline (no network, no API key, no Spark)

```bash
cd research/access-autonomy
uv sync --locked                     # installs numpy and matplotlib only
uv run --no-sync python harness/verify.py
```

`harness/verify.py` validates every committed JSON artifact in `results/`, checks `0` temporal leakage violations, recomputes all 3-way live-model summary rows directly from `results/live_models_panel.jsonl`, and scores `P1`–`P9` into `results/prereg_verdicts.json`.

### 2. Rebuild all five figures and the standalone HTML report offline

```bash
cd research/access-autonomy
uv run --no-sync python harness/figures.py
```

### 3. Re-run the full pipeline, ML benchmarks, audits, 100k study, factorial & live panel

```bash
cd research/access-autonomy
uv sync --group pipeline --group live --group test
uv pip install --no-deps -e ../..
PYTHONPATH=. .venv/bin/python -m pytest tests/ -v
PYTHONPATH=. .venv/bin/python -m pipeline.dags.access_autonomy_dag
PYTHONPATH=. .venv/bin/python -m ml.serve
PYTHONPATH=. .venv/bin/python -m ml.workflow_risk
PYTHONPATH=. .venv/bin/python -m verifier.audit
PYTHONPATH=. .venv/bin/python -m benchmark.run_study --workflows 10000 --seeds 10 --workers 8
PYTHONPATH=. .venv/bin/python -m benchmark.tenure_factorial
# Live panel requires OPENAI_API_KEY, ANTHROPIC_API_KEY and Vertex AI credentials (~$6.05 total):
PYTHONPATH=. .venv/bin/python -m benchmark.run_live_models --per-category 10 --tenure-stream 160 --workers 10
```

## Files

| Path | What |
|---|---|
| [`PREREGISTRATION.md`](PREREGISTRATION.md) | Experimental design and predictions `P1`–`P9`, committed before runs |
| [`pyproject.toml`](pyproject.toml), [`uv.lock`](uv.lock) | Isolated study environment (`numpy`/`matplotlib` by default; `pipeline`, `live`, `test` groups) |
| [`sandbox/`](sandbox/) | `EnterpriseDirectory` (with authoritative `event_log`), nested groups, fault injection, workload generator and MCP server |
| [`pipeline/`](pipeline/) | Checksum-verified UCI ingestion, leak-free Apache Spark 3.5 + Iceberg v2 ETL and Airflow DAG |
| [`ml/`](ml/) | Training-era identity-resource graph, 6-model UCI benchmark, constant-budget workflow LightGBM ranker and Uvicorn inference/drift service |
| [`verifier/`](verifier/) | 4-dimension independent oracle, production verifier (`snapshots + ledger`), and 16-class falsification + 10k empty audit |
| [`benchmark/`](benchmark/) | 10-seed 100k matched-agent harness, 360-cell Tenure factorial study, and live 3-model-family tool-calling runner |
| [`harness/verify.py`](harness/verify.py), [`harness/figures.py`](harness/figures.py) | Offline verification of every committed artifact and figure/HTML report generator |
| [`results/`](results/) | Committed manifests, ML/fixed-budget/latency/audit/100k/factorial/refund JSONs, 1,110 raw live rollouts (`live_models_panel.jsonl`) and scored verdicts |
| [`report/`](report/) | Five figures and standalone [`access-autonomy.html`](report/access-autonomy.html) |
| [`tests/`](tests/) | Unit, 16-class verifier audit, leakage-gate, and live Go `agentgate-gateway` MCP proxy integration tests |
