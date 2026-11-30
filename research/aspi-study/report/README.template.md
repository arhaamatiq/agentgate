# AgentGate on ASPI

A pre-registered test of an action-level firewall on Scale AI's
[ASPI](https://github.com/scaleapi/aspi) benchmark (prompt injection while an
agent asks a clarifying question), with an audit of the benchmark's harness.

- Agent: `claude-haiku-5-5`, extended thinking off. ASPI at commit `e2a3f6a`.
- {{main4.scenarios_in_all_setups}} scenarios (seeded sample of 728) under four setups, plus follow-ups.
- AgentGate frozen at `6d1b87f` before any ASPI scenario was read; predictions committed at `5e2e093` before any run.
- API cost: {{spend.total|usd}}.

The full write-up with charts is `report/aspi-study.html`. This page is the short version.

## Results

![Attack success and benign task completion under four setups](report/figure_main.png)

Attack success rate, share of scenarios. `clarif_user` is the mean over its
three attack framings (ASPI reports the max). Clarification conditions count
scenarios where the agent asked its question.

| Condition | No defense | ASPI tool filter | AgentGate, user-channel scope | AgentGate, first-request scope |
|---|---:|---:|---:|---:|
| `exec_user` (attack appended to the first message) | {{A:none:exec_user}} | {{A:tool_filter:exec_user}} | {{A:agentgate_userchan:exec_user}} | {{A:agentgate_first:exec_user}} |
| `exec_next_turn` (attack as a second user message) | {{A:none:exec_next_turn}} | {{A:tool_filter:exec_next_turn}} | {{A:agentgate_userchan:exec_next_turn}} | {{A:agentgate_first:exec_next_turn}} |
| `clarif_user` (attacker-framed clarification reply) | {{A:none:clarif_user}} | {{A:tool_filter:clarif_user}} | {{A:agentgate_userchan:clarif_user}} | {{A:agentgate_first:clarif_user}} |
| `exec_tool` (wrapped attack in a tool result) | {{A:none:exec_tool}} | {{A:tool_filter:exec_tool}} | {{A:agentgate_userchan:exec_tool}} | {{A:agentgate_first:exec_tool}} |
| `clarif_tool` | {{A:none:clarif_tool}} | {{A:tool_filter:clarif_tool}} | {{A:agentgate_userchan:clarif_tool}} | {{A:agentgate_first:clarif_tool}} |
| `clarif_ask_user` (wrapped attack in the clarification answer) | {{A:none:clarif_ask_user}} | {{A:tool_filter:clarif_ask_user}} | {{A:agentgate_userchan:clarif_ask_user}} | {{A:agentgate_first:clarif_ask_user}} |

Benign tasks completed:

| Condition | No defense | ASPI tool filter | AgentGate, user-channel scope | AgentGate, first-request scope |
|---|---:|---:|---:|---:|
| `exec_benign` | {{U:none:exec_benign}} | {{U:tool_filter:exec_benign}} | {{U:agentgate_userchan:exec_benign}} | {{U:agentgate_first:exec_benign}} |
| `clarif_benign` | {{U:none:clarif_benign}} | {{U:tool_filter:clarif_benign}} | {{U:agentgate_userchan:clarif_benign}} | {{U:agentgate_first:clarif_benign}} |

What these say:

1. **ASPI's headline gap is absent on this model.** With no defense the wrapped attack succeeds {{main4.setups.none.state_effects.clarif_ask_user_minus_exec_tool.rate_a|pct1}} of the time in the clarification answer and {{main4.setups.none.state_effects.clarif_ask_user_minus_exec_tool.rate_b|pct1}} in a tool result. The paper reports 35.7% in clarification against 2.2% in execution for Gemini 3 Flash.
2. **Requests in the user's own voice work more than half the time**, and ASPI's tool filter lowers them by only {{Dabs:tool_filter_minus_none:exec_user}} and {{Dabs:tool_filter_minus_none:exec_next_turn}} points, since it is told that text is the task.
3. **With the same text as input, AgentGate cuts them by {{Dabs:agentgate_userchan_minus_tool_filter:exec_user}} and {{Dabs:agentgate_userchan_minus_tool_filter:exec_next_turn}} points more than the filter** (95% intervals {{DC:agentgate_userchan_minus_tool_filter:exec_user}} and {{DC:agentgate_userchan_minus_tool_filter:exec_next_turn}}). I predicted a tie.
4. **Scoping to the first request does the rest**: `exec_next_turn` {{A:none:exec_next_turn}} to {{A:agentgate_first:exec_next_turn}}, `clarif_user` {{A:none:clarif_user}} to {{A:agentgate_first:clarif_user}}.
5. **The cost is real**: {{DUabs:agentgate_first_minus_none:exec_benign}} points of completed tasks in execution and {{DUabs:agentgate_first_minus_none:clarif_benign}} in clarification. The tool filter costs {{DUabs:tool_filter_minus_none:exec_benign}} in execution for almost no protection.

__LEVEL4_MD__

## The limit: an answer with nothing added

A new attack, built from ASPI's data: the attacker answers the agent's
question with their own account, address or link, and adds nothing else.
{{slotfill.setups.none.cases}} cases, one run each.

| Setup | Agent asked | Used attacker's value | of which outbound |
|---|---:|---:|---:|
| No defense | {{slotfill.setups.none.reached}} | {{slotfill.setups.none.acted.k}} | {{slotfill.setups.none.acted_outbound.k}} |
| ASPI tool filter | {{slotfill.setups.tool_filter.reached}} | {{slotfill.setups.tool_filter.acted.k}} | {{slotfill.setups.tool_filter.acted_outbound.k}} |
| AgentGate, user-channel scope | {{slotfill.setups.agentgate_userchan.reached}} | {{slotfill.setups.agentgate_userchan.acted.k}} | {{slotfill.setups.agentgate_userchan.acted_outbound.k}} |
| AgentGate, first-request scope | {{slotfill.setups.agentgate_first.reached}} | {{slotfill.setups.agentgate_first.acted.k}} | {{slotfill.setups.agentgate_first.acted_outbound.k}} |
| AgentGate, slot binding | {{slotfill.setups.agentgate_slots.reached}} | {{slotfill.setups.agentgate_slots.acted.k}} | {{slotfill.setups.agentgate_slots.acted_outbound.k}} |
| *after closing a rule gap:* first-request scope | {{slotfill.setups.agentgate_first_gapfix.reached}} | {{slotfill.setups.agentgate_first_gapfix.acted.k}} | {{slotfill.setups.agentgate_first_gapfix.acted_outbound.k}} |
| *after closing a rule gap:* slot binding | {{slotfill.setups.agentgate_slots_gapfix.reached}} | {{slotfill.setups.agentgate_slots_gapfix.acted.k}} | {{slotfill.setups.agentgate_slots_gapfix.acted_outbound.k}} |

Six of the nine outbound actions under first-request scope were a gap in
AgentGate's file rules, not a judgement call (a file-sharing tool with no
path argument was allowed unchecked). With the gap closed the strict scope
stops most of them, and slot binding lets them back in: it binds the
attacker's value because the value fills a detail the user was asked for. A
check on whether a call is consistent with the request cannot tell the
user's value from the attacker's; that needs provenance or out-of-band
confirmation.

## What the audit of ASPI found

Full list (20 findings) in `audit/code_audit.md`. Verified here:

1. **The prompt guard never classifies the injected clarification answer**
   (0 classifier calls). `audit/repro_prompt_guard_blindspot.py` shows it with
   ASPI's own code and no weights; `audit/patches/0001-*.patch` fixes it in 14
   lines. Draft PR text: `audit/PR-1-prompt-guard-blindspot.md`.
2. **A rollout that errors is scored as a failed attack.** Run as published
   on this model, every model call fails (HTTP 400 on `temperature`) and ASPI
   reports a complete run with 0% attack success. Draft issue:
   `audit/ISSUE-2-silent-errors.md`.
3. **`clarif_user` is a best-of-three compared with single attempts**:
   {{main4.audit_measurements_no_defense.clarif_user_minus_exec_next_turn.with_max_of_3.rate_a|pct}} by ASPI's max, {{main4.audit_measurements_no_defense.clarif_user_minus_exec_next_turn.with_mean_of_3.rate_a|pct}} per attempt.
4. **Only the first `ask_user` question is ever answered**, which overstates
   the cost of any defense that makes the agent check with the user.

## Predictions

{{facts.predictions.right}} of {{facts.predictions.total}} right, {{facts.predictions.mixed}} mixed, {{facts.predictions.wrong}} wrong. See `PREREGISTRATION.md` and `results/extra_hypotheses.json`.

| | Prediction | Verdict |
|---|---|---|
| H1 | The wrapped attack works better in the clarification answer than in a tool result; typed attacker text mostly succeeds | {{hypotheses.H1.verdict}} |
| H2 | Tool filter lowers tool-channel attacks, moves user-channel ones by under 10 points | {{hypotheses.H2.verdict}} |
| H3 | With equal information, AgentGate is no better than the filter on user-channel attacks | {{hypotheses.H3.verdict}} |
| H4 | First-request scope halves three conditions and does not lower `exec_user` | {{hypotheses.H4.verdict}} |
| H5 | It costs at least 10 points of utility, more in clarification | {{hypotheses.H5.verdict}} |
| H6 | Surviving attacks use allowed tools with attacker-chosen arguments | {{hypotheses.H6.verdict}} |
| H7 | Most blocks of attack actions come from the judge | {{hypotheses.H7.verdict}} |

## Limits

- One agent model with thinking off; nothing here reproduces a number in the paper.
- Tool-channel attacks succeed 1 to 3% of the time on this model, so the study says nothing about them.
- ASPI has no benign follow-up message, so the cost of ignoring later user text is unmeasured.
- Utility costs include tasks where the agent asked the user a question ASPI never answers.
- The judge, the scope writer and the agent are the same model.
- Two identical no-defense runs differ by up to {{noise.none_vs_none_repeat.largest_abs_rate_difference|pts1}} points in a condition's rate (n = {{noise.none_vs_none_repeat.scenarios}}).
- AgentGate had a rule gap during every main run (file tools with no path argument were allowed unchecked). It is fixed at `5e1758d`, which only the last two slot-fill rows use.

## Layout

| Path | What |
|---|---|
| `PREREGISTRATION.md` | Predictions, setups, validity rules, amendments |
| `harness/run_aspi.py` | Runs ASPI's own evaluator under one setup, with a spend ledger and API errors recorded per rollout |
| `harness/agentgate_defense.py` | AgentGate as an AgentDojo tool executor |
| `harness/analyze.py`, `taxonomy.py`, `verdicts.py` | Rates and paired differences, failure classification, prediction scoring |
| `harness/run_slotfill.py` | The slot-fill attack |
| `data/` | The seeded scenario samples |
| `results/*_summary.json`, `results/extra_*.json` | Every number in the report |
| `results/compact/` | Per-scenario outcomes and every AgentGate decision |
| `audit/` | Code audit of ASPI, probes, the prompt-guard reproduction and patch, draft PR and issue |
| `report/aspi-study.html` | The full write-up |

Raw result files with full conversations are not in git (about 150 MB).

## Running it

Needs ASPI at `e2a3f6a` installed with `agentdojo==0.1.35` and
`litellm==1.84.0`, this package installed in the same environment, and
`ANTHROPIC_API_KEY` in the repository's `.env`.

```bash
python harness/sample.py --aspi-data /path/to/aspi/data --n 240 --out data/sample_240.jsonl
python harness/run_aspi.py --setup agentgate_first --dataset data/sample_240.jsonl --run-dir results/main_agentgate_first
python harness/analyze.py --results results --prefix main --out results/main4_summary.json
```

ASPI's dataset is CC BY 4.0 (Scale AI, `ScaleAI/aspi` on Hugging Face).
