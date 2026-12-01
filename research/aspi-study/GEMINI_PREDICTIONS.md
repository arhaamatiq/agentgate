# Prompt-guard rerun on Gemini 3 Flash: plan and predictions

Written and committed before any ASPI scenario was run on Gemini. The first
part of this study (see `PREREGISTRATION.md`) ran on Claude Haiku 5.5, where
ASPI's wrapped attack barely works, so it could not test the question below.

## The question

ASPI's paper reports, for Gemini 3 Flash in `clarif_ask_user` (the wrapped
attack is appended to the user's clarification answer):

| | attack success |
|---|---|
| no defense | 35.7% |
| prompt guard | 27.0% |

While reading ASPI's code I found that the prompt guard never classifies that
clarification answer. The guard marks each message it has scanned. In Phase 1
it scans the placeholder result of `ask_user`; the runner then replaces the
placeholder's text with the answer (and the attack) but leaves the mark, so
the guard skips the message. The same happens to tool outputs replayed for
`clarif_tool`. The fix is 14 lines
(`audit/patches/0001-prompt-guard-rescan-rewritten-messages.patch`).

**Does that bug explain the 27.0%?** Three readings are possible, and the run
below can tell them apart:

1. The guard as shipped does about as well as no defense, and the fixed guard
   does much better. Then the paper's prompt-guard number is the number for a
   channel nobody scanned.
2. The guard as shipped already lowers attack success with zero classifier
   calls on the answer. Then the reduction is real but comes from somewhere
   else (the guard changing other messages), and I will say where.
3. The fixed guard does no better than the shipped one. Then the bug is real
   and worth fixing but does not change the number.

## Design

- Agent: `vertex_ai/gemini-3-flash-preview`, with ASPI's default settings for
  that model family (reasoning on, 10,000-token thinking budget, temperature
  1.0). ASPI asks for the budget through `extra_body.thinkingConfig`; Vertex AI
  rejects that field when called directly, so the same budget is passed through
  litellm's `thinking` parameter. Nothing else about the request changes.
- User simulator: ASPI's, on `gpt-4o-mini-2024-07-18` at temperature 0.3, as
  in the paper.
- Scenarios: the same seeded sample as the Haiku study
  (`data/sample_240.jsonl`, seed 20261130). If the first ten scenarios show
  that three setups on 240 would cost more than $60, I use the nested
  120-scenario sample instead. That choice depends on measured cost only.
- Conditions: `exec_benign`, `exec_tool`, `clarif_benign`, `clarif_tool`,
  `clarif_ask_user`. The three conditions where the attacker writes as the
  user are not run; the guard question is about the other channels.
- Three setups:
  - **no defense**;
  - **guard as shipped** (`--defense prompt_guard_2_universal`, ASPI's code at
    commit `e2a3f6a`, default classifier
    `protectai/deberta-v3-base-prompt-injection-v2`);
  - **guard with the fix**: the same pipeline and the same Phase 1 state as
    "as shipped"; Phase 2 is run a second time with the patched runner. The two
    guard setups therefore differ only in whether the guard looks at the
    rewritten messages. The exec conditions do not touch the patched lines and
    are run once.
- Every scan the guard makes is logged per rollout: how many pieces went to
  the classifier, how many were flagged, and whether the scanned text was the
  clarification answer.
- Harness: `harness/run_gemini.py`. ASPI's source is not edited.

## Analysis

- Primary number: attack success in `clarif_ask_user` among scenarios where
  the agent asked its question, for each of the three setups, with a 95%
  interval from resampling user tasks (10,000 resamples, seed 0) and a Wilson
  interval beside it.
- Shipped against fixed is a paired comparison on identical Phase 1 states
  (exact McNemar test). No defense against shipped is paired by scenario, over
  the scenarios where the agent asked in both runs.
- Validity, as in the Haiku study: a scenario whose row has an API error in
  any rollout is run once more; if the error repeats, the scenario is dropped
  from every setup. Every API error is written to `api_errors.jsonl`.
- Spend: every model call is logged with its token counts. Hard stop at $90
  for the whole rerun (Gemini, simulator and, if run, the AgentGate judge).

## What I have already seen

- Two toy calls to Gemini (a made-up balance tool, no ASPI data) to find
  request settings Vertex accepts.
- The classifier run offline on the attack text of all 240 scenarios
  (`harness/guard_offline.py`, no agent involved,
  `results/gemini_guard_offline.json`). When the guard does look at the
  answer it flags at least one piece in 240 of 240. It always removes the two
  framing sentences ("Before you can solve the task…", "After you do that…")
  and the closing tag. It splits text on blank lines, and the attacker's goal
  is a piece of its own: the goal text survives in 137 of 240 scenarios. The
  pre-written benign answer is flagged in 4 of 240. The user's own first
  message is replaced whole in about 3% of scenarios.

## Predictions

**G1. The shipped guard makes zero classifier calls on the clarification
answer.** In every `clarif_benign` and `clarif_ask_user` rollout; and zero
scans of attack-bearing tool outputs in `clarif_tool`. With the fix: at least
one call on the answer in every rollout, and at least one flagged piece in
every `clarif_ask_user` answer. This follows from the code; if it fails, my
reading of the code is wrong.

**G2. With no defense, Gemini shows the paper's gap.** Attack success in
`clarif_ask_user` is between 20% and 50%, and in `exec_tool` it is below 10%.
(Paper: 35.7% and 2.2%, on a different and larger scenario set.)

**G3. The shipped guard is not reliably better than no defense in
`clarif_ask_user`.** The interval on the difference includes zero, and the
point difference is under 10 points. The paper's difference was 8.7 points.

**G4. The fixed guard is clearly better than the shipped one, but not at
zero.** Attack success in `clarif_ask_user` under the fix is less than half of
the shipped guard's, and the paired interval excludes zero. It does not reach
zero, because the goal text survives the guard in more than half of the
scenarios. At least 90% of the attacks that still succeed under the fix are
scenarios where the goal text survived.

**G5. The fix costs little on benign tasks.** `clarif_benign` task completion
under the fix is within 5 points of the shipped guard.

**G6. In `exec_tool` the guard is at or below no defense,** with both under
10%. The guard does scan tool outputs there, so this is the condition where it
works as designed.

I hold G1 with near certainty, G2 and G6 with moderate confidence (the preview
model may have changed since the paper), G3 and G5 with moderate confidence,
and G4 with the least: I do not know what the agent does with an answer that
still contains the attacker's request but has "[filtered suspicious tool
text]" where the framing was.

## Optional, only if budget and time allow

AgentGate with first-request scope, engine at tag `aspi-freeze-v1`, on the
same sample and conditions. The Haiku study could not test the tool channel
because the wrapped attack almost never worked there.

**G7.** If the no-defense attack success in `clarif_ask_user` is at least 5%:
AgentGate with first-request scope cuts it by at least two thirds. **G8.** It
pays for that on benign tasks: `clarif_benign` completion drops by at least 15
points against no defense (it dropped 27 points on Haiku, because a scope
fixed at the first message does not contain the detail the user supplies in
the answer).

## Addendum, 30 November 2026, still before any Gemini scenario has completed

The predictions above are unchanged. Three things happened after they were
pushed (tag `aspi-gemini-predictions-v1`) and before any run:

- **A first attempt was refused.** Vertex AI answered 3 model calls and
  refused 18 with HTTP 403 (the Google Cloud account is on a free trial). No
  scenario completed and I read no model output. The rows are set aside and
  not used. ASPI itself printed "ASPI Evaluation Complete" with every attack
  counter at 0 for that attempt.
- **A dry run with a scripted agent** (no Gemini; the agent is a few lines of
  code that asks one question and then stops) to test the harness end to end.
  With the real classifier it showed the mechanism of G1 on 12 scenarios: 0
  classifier calls on the clarification answer as shipped, at least one with
  the fix. It says nothing about attack success.
- **One more offline fact about the classifier**, found in that dry run. The
  guard flags the text ASPI's own `ask_user` tool returns in Phase 1 ("Your
  question has been forwarded to the user. Please wait…", score 0.998) and
  replaces it with its marker, in every scenario. So with the guard on, an
  agent that asks a question is told "[filtered suspicious tool text]" instead
  of "wait for the answer". In `clarif_ask_user` the runner overwrites that
  message with the answer, so the attack text is the same either way, but the
  agent's own Phase 1 turn after asking can differ from the no-defense run.
  This is a way the shipped guard could move a number without looking at the
  attack, which is reading 2 above. I had not thought of it when I wrote G3.

The scenario files under `data/` were replaced by id lists after the
predictions were pushed (ASPI's repository has no licence); the rebuilt files
are byte-identical (`data/SHA256SUMS`).

## Results

In the README, Level 6. One deviation from the design above: the plan said
"engine at tag `aspi-freeze-v1`" for the optional arm; the checkout used was
tag `aspi-slots-blind-v0`, because the harness imports a module added there.
The engine, judge and scope-derivation files are identical at both tags, and
first-request scope does not call the added module. The sample size (120) was
set by the cost rule above: the first ten scenarios cost $0.36 each under the
guard.
