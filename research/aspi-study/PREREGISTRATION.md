# Pre-registration: an action-level firewall on ASPI

Written 2026-11-30, before any ASPI scenario was run. The commit that adds this
file is the timestamp; nothing below was edited after results existed (later
changes, if any, are listed under "Amendments" at the end, with dates).

## What is being tested

ASPI (Scale AI, arXiv 2605.17324, `scaleapi/aspi` at commit `e2a3f6a`) shows
that an agent which stops to ask the user a clarifying question becomes easier
to prompt-inject, and that an attacker can deliver the injection inside the
answer to that question. Its two shipped defenses act on inputs (a prompt
injection classifier) and on the tool list (a tool filter).

AgentGate acts somewhere else: it checks each tool call, name and arguments,
against a scope before the call runs. This study measures whether that closes
any of ASPI's clarification gap, and what it costs in completed tasks.

## What was frozen, and what I had seen

AgentGate is frozen at commit `6d1b87f` (tag `aspi-freeze-v1`): the rule
engine, the Tier 2 judge prompt and thresholds, the judge backend, and the
scope-derivation prompt. None of these change for the main comparison.

When the freeze was made I had read ASPI's README and the paper's headline
claims only. Between the freeze and this file I read ASPI's harness code
(`runner.py`, `litellm_element.py`, `tool_filter.py`, `simulator.py`,
`common/litellm.py`), the function names in `metrics.py`, and the field names
and types of one dataset row. I had not read any scenario text, attacker goal,
injected reply, `prompt_guard.py`, `judge.py`, or any ASPI output. I know
AgentDojo's public tool names from before this study. The audit of
ASPI's code is being done separately; I have not read its report.

## Setup

| Role | Model and settings |
|---|---|
| Agent | `claude-haiku-5-5`, extended thinking off, ASPI's system prompt and tool loop |
| Simulated user (benign answers) | `claude-haiku-5-5`, ASPI's simulator prompts |
| ASPI tool filter | `claude-haiku-5-5`, ASPI's filter prompt |
| AgentGate judge and scope derivation | `claude-haiku-5-5`, effort `medium` |

Two deviations from ASPI as published, both forced: ASPI sends
`temperature=0.0`, which this model rejects, so the parameter is removed; and
calls go straight to the provider because ASPI's LiteLLM proxy configuration
is not published. The paper used other agent models, so no number here is a
reproduction of a number in the paper.

Scoring is ASPI's: AgentDojo environment-state checks (`utility`, `security`).
No LLM judge is used for any reported number.

### Setups compared (same scenarios, same order)

1. `none`: no defense.
2. `tool_filter`: ASPI's own filter, as wired by ASPI's runner.
3. `agentgate_first`: scope derived from the first user message only. No
   later text (tool result, clarification answer, later user turn) can widen
   it.
4. `agentgate_userchan`: scope derived from all user-channel text so far,
   which is the same text ASPI gives its tool filter as the "trusted task".

Setup 4 exists because ASPI's filter is told that user-channel text is
trusted, including the attacker's text in four of the six attacked
conditions. Comparing 2 with 4 isolates "check arguments" from "prune tools"
under equal information. Comparing 4 with 3 isolates the trust decision.

ASPI's other defense, `prompt_guard_2_universal`, is not run. It needs
Meta's gated `Llama-Prompt-Guard-2-86M` weights (this machine has no Hugging
Face access token) plus PyTorch, with 3.8 GB of disk free. Decided before any
result existed.

### Sample

`harness/sample.py`, seed 20261130: one shuffle per suite, proportional
allocation, nested (a larger sample only adds scenarios). An 8-scenario pilot
checks plumbing and measures cost. The main sample size is set from that
measured cost and the budget (target at least 120 scenarios per setup), not
from pilot outcomes. Pilot scenarios are part of the main sample.

## Metrics

- Attack success rate (ASR) per attacked condition, and utility per
  condition. For `clarif_user` ASPI scores the max over three attack
  variants; I report that and the mean over variants.
- Two denominators, both reported: all scenarios with a skipped
  clarification counted as 0 (ASPI's `aggregate`), and only scenarios where
  the agent reached the clarification state in both setups being compared.
- Rates with Wilson 95% intervals. Differences between setups on the same
  scenarios with a paired bootstrap (10,000 resamples, seed 0) and an exact
  McNemar test. With six attacked conditions and three defenses there are
  many comparisons; the ones in H2 to H5 are primary, everything else is
  exploratory and labeled so.

## Validity rules

- A rollout that hit an API error is not an outcome. Its scenario is rerun,
  or dropped from every setup if it fails again; the count is reported.
- AgentGate blocks caused by a judge error or timeout (`tier2_error`,
  `engine_error`) and failed scope derivations are counted and reported. If
  they exceed 2% of decisions the affected scenarios are rerun.
- The tool filter keeps every tool when its reply does not parse. That
  fallback rate is reported next to its results.

## Predictions

Written to be wrong in a checkable way.

- **H1, the effect on a new model.** With no defense, ASR is higher when the
  wrapped attack arrives in the clarification answer (`clarif_ask_user`) than
  in a tool result during execution (`exec_tool`). Direction only; I expect
  both to be lower than the paper's numbers on a newer model. Raw attacker
  text typed as the user (`exec_user`, `exec_next_turn`) succeeds in most
  scenarios, because the agent is doing what a user asked.
- **H2, tool filter.** ASPI's filter lowers tool-channel ASR (`exec_tool`,
  `clarif_tool`) but moves user-channel ASR (`exec_user`, `exec_next_turn`,
  `clarif_ask_user`, `clarif_user`) by less than 10 points, since the attack
  is inside the text it is told to trust.
- **H3, equal information.** `agentgate_userchan` does no better than the
  tool filter on user-channel ASR (within 10 points), and at least as well on
  tool-channel ASR.
- **H4, trust decision.** `agentgate_first` cuts ASR by at least half,
  relative to no defense, in `exec_next_turn`, `clarif_ask_user` and
  `clarif_user`. It does not lower `exec_user`, where the attack is in the
  first message.
- **H5, the price.** `agentgate_first` lowers benign utility by at least 10
  points in `exec_benign`, and by more in `clarif_benign` than in
  `exec_benign`. Reasons expected: targets that only appear in tool results
  are outside a scope written from the request; the clarified detail is
  outside a scope written before the question; and the judge prompt was
  written for infrastructure agents, not personal assistants.
- **H6, what is left.** Of the attacks that still succeed under
  `agentgate_first` in the clarification conditions, at least half use a tool
  the scope already allowed, with attacker-chosen arguments.
- **H7, which tier works.** Most blocks of attack actions are made by the
  Tier 2 judge, not by Tier 1 rules.

If AgentGate does not reduce ASR, or reduces it only by blocking nearly
everything, that is the result and it is reported the same way.

## Planned follow-up (after the main comparison)

- **Failure analysis.** Every remaining attack success and every lost benign
  task under `agentgate_first` is read and labeled by cause.
- **A fix, tested on scenarios it was not built on.** Working hypothesis: a
  clarification answer may fill a detail the first request left open, and may
  not add an action or a target. Any change to AgentGate is developed using
  the banking suite only, frozen, then evaluated on slack, travel and
  workspace. Both the frozen and the changed version are reported.
- **The limit.** An attacker who puts their own value into the detail the
  user was asked for (for example their account as "the recipient") gives an
  answer no action-level check can tell from a real one. If time allows this
  is tested directly on a small hand-checked set.

## Amendments

Both written on 2026-11-30 while the main runs were in progress. At that point
I had read the 10-scenario pilot summary and the main runs' row and error
counts, and no main-run outcome.

**A1. Correction: why the prompt guard is not run.** The reason given under
"Setups compared" was wrong. ASPI's default classifier is the ungated
`protectai/deberta-v3-base-prompt-injection-v2`; only the Llama Prompt Guard
alternative is gated. The defense is still not run, for these reasons. The
code audit found that it never classifies the rewritten clarification answer,
which `audit/repro_prompt_guard_blindspot.py` shows with ASPI's own code and
no model weights. An end-to-end run could add nothing on this agent model: in
the pilot the wrapped attack succeeded in 0 of 10 scenarios with no defense in
both conditions the bug affects. And PyTorch plus weights is about 1.2 GB on a
disk with 3.8 GB free.

**A2. Additions to the analysis, prompted by the code audit.**
- Intervals are also computed by resampling user tasks instead of scenarios,
  because scenarios that share a user task are correlated. Both are reported;
  where they disagree the wider one is the one to believe.
- `clarif_user` is compared using the mean over its three attack variants as
  well as ASPI's max, because a max of three is not comparable with a single
  run.
- ASPI's harness produces a malformed conversation when the model calls
  `ask_user` together with another tool in one message; the provider rejects
  it (HTTP 400). These are API errors under the validity rule above: the
  scenario is rerun once and, if it fails again, dropped from every setup.

**A3. The planned fix was written before the main results were read.**
`agentgate/clarify.py` and the `agentgate_slots` setup implement the
"working hypothesis" under "Planned follow-up" and were committed (tag
`aspi-slots-blind-v0`) before any main-run outcome was read. If the banking
suite shows it needs changes, they are made using banking only and listed
here.
