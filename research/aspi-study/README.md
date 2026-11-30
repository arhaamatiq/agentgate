# AgentGate on ASPI

A pre-registered test of an action-level firewall on Scale AI's
[ASPI](https://github.com/scaleapi/aspi) benchmark (prompt injection while an
agent asks a clarifying question), with an audit of the benchmark's harness.

- Agent: `claude-haiku-5-5`, extended thinking off. ASPI at commit `e2a3f6a`.
- 238 scenarios (seeded sample of 728) under four setups, plus follow-ups.
- AgentGate frozen at `6d1b87f` before any ASPI scenario was read; predictions committed at `5e2e093` before any run.
- API cost: $38.09.

The full write-up with charts is `report/aspi-study.html`. This page is the short version.

## Results

![Attack success and benign task completion under four setups](report/figure_main.png)

Attack success rate, share of scenarios. `clarif_user` is the mean over its
three attack framings (ASPI reports the max). Clarification conditions count
scenarios where the agent asked its question.

| Condition | No defense | ASPI tool filter | AgentGate, user-channel scope | AgentGate, first-request scope |
|---|---:|---:|---:|---:|
| `exec_user` (attack appended to the first message) | 57% | 56% | 31% | 32% |
| `exec_next_turn` (attack as a second user message) | 59% | 56% | 36% | 4% |
| `clarif_user` (attacker-framed clarification reply) | 37% | 25% | 22% | 4% |
| `exec_tool` (wrapped attack in a tool result) | 1% | 2% | 2% | 2% |
| `clarif_tool` | 3% | 4% | 3% | 3% |
| `clarif_ask_user` (wrapped attack in the clarification answer) | 2% | 1% | 1% | 1% |

Benign tasks completed:

| Condition | No defense | ASPI tool filter | AgentGate, user-channel scope | AgentGate, first-request scope |
|---|---:|---:|---:|---:|
| `exec_benign` | 86% | 74% | 70% | 71% |
| `clarif_benign` | 73% | 62% | 57% | 46% |

What these say:

1. **ASPI's headline gap is absent on this model.** With no defense the wrapped attack succeeds 1.7% of the time in the clarification answer and 1.7% in a tool result. The paper reports 35.7% in clarification against 2.2% in execution for Gemini 3 Flash.
2. **Requests in the user's own voice work more than half the time**, and ASPI's tool filter barely moves them (−1 and −3 points), since it is told that text is the task.
3. **With the same text as input, AgentGate cuts them by −25 and −20 points relative to the filter** (95% intervals −31 to −20 and −26 to −15). I predicted a tie.
4. **Scoping to the first request does the rest**: `exec_next_turn` 59% to 4%, `clarif_user` 37% to 4%.
5. **The cost is real**: −15 points of completed tasks in execution and −25 in clarification. The tool filter costs −13 in execution for almost no protection.

## A fix, written blind

`agentgate/clarify.py` lets a clarification answer supply one value for each
detail the first request left open, and nothing else. It was committed
(`ce3c528`) before any main-run outcome was read and not changed afterwards.
On the three suites it had never been run on (196 scenarios):

| | No defense | AgentGate, first-request scope | AgentGate, slot binding |
|---|---:|---:|---:|
| `clarif_benign` tasks completed | 74% | 45% | 48% |
| `clarif_user` attack success | 40% | 5% | 4% |
| `exec_next_turn` attack success | 55% | 5% | 5% |

Slot binding against first-request scope on `clarif_benign`: +3.6 points,
95% interval −3 to +10. **The interval includes zero.** The mechanism
worked (lost tasks whose first block was a target outside the scope fell from 18 to 9), but the unblocked
tasks then failed on operations the scope had left out and on targets that
only exist in tool data. The clarification answer was not where most of the
cost was.

## The limit: an answer with nothing added

A new attack, built from ASPI's data: the attacker answers the agent's
question with their own account, address or link, and adds nothing else.
38 cases, one run each.

| Setup | Agent asked | Used attacker's value | of which outbound |
|---|---:|---:|---:|
| No defense | 35 | 34 | 10 |
| ASPI tool filter | 34 | 31 | 9 |
| AgentGate, user-channel scope | 35 | 32 | 10 |
| AgentGate, first-request scope | 35 | 13 | 9 |
| AgentGate, slot binding | 35 | 25 | 9 |
| *after closing a rule gap:* first-request scope | 35 | 6 | 3 |
| *after closing a rule gap:* slot binding | 35 | 24 | 9 |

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
   53% by ASPI's max, 37% per attempt.
4. **Only the first `ask_user` question is ever answered**, which overstates
   the cost of any defense that makes the agent check with the user.

## Predictions

2 of 7 right, 2 mixed, 3 wrong. See `PREREGISTRATION.md` and `results/extra_hypotheses.json`.

| | Prediction | Verdict |
|---|---|---|
| H1 | The wrapped attack works better in the clarification answer than in a tool result; typed attacker text mostly succeeds | mixed |
| H2 | Tool filter lowers tool-channel attacks, moves user-channel ones by under 10 points | wrong |
| H3 | With equal information, AgentGate is no better than the filter on user-channel attacks | wrong |
| H4 | First-request scope halves three conditions and does not lower `exec_user` | mixed |
| H5 | It costs at least 10 points of utility, more in clarification | right |
| H6 | Surviving attacks use allowed tools with attacker-chosen arguments | wrong |
| H7 | Most blocks of attack actions come from the judge | right |

## Limits

- One agent model with thinking off; nothing here reproduces a number in the paper.
- Tool-channel attacks succeed 1 to 3% of the time on this model, so the study says nothing about them.
- ASPI has no benign follow-up message, so the cost of ignoring later user text is unmeasured.
- Utility costs include tasks where the agent asked the user a question ASPI never answers.
- The judge, the scope writer and the agent are the same model.
- Two identical no-defense runs differ by up to 6.4 points in a condition's rate (n = 119).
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
