# An action-level firewall on ASPI

*Research note · 30 November 2026*

ASPI, Scale AI's benchmark for prompt injection while an agent asks a clarifying question, ships two defenses: one filters inputs, the other prunes the tool list. This note tests a third kind. AgentGate checks every tool call, name and arguments, against a scope written from the user's request. All predictions were committed before the first run. 2 of 7 held, 2 half held and 3 were wrong. A rerun of ASPI's prompt-guard defense on the paper's own model, Gemini 3 Flash, is Level 6.

*238 scenarios × 4 setups, plus follow-ups · agents claude-haiku-5-5 (Levels 1 to 5) and gemini-3-flash-preview (Level 6) · ASPI at e2a3f6a · AgentGate frozen at tag aspi-freeze-v1 · predictions at tag aspi-prereg-v1 · API cost $38.09 + $46.08*

- **59% → 4%**: Attack success when the attacker's request arrives as a second user message: no defense, then AgentGate scoped to the first request.
- **35% → 8%**: Attack success in the paper's headline condition on its own model, Gemini 3 Flash (a wrapped instruction in the clarification answer): no defense, then AgentGate as frozen before the study. ASPI's prompt guard: 32% as shipped.
- **0 calls**: Classifier calls ASPI's prompt-guard defense makes on the injected clarification answer, in 63 of 63 rollouts on Gemini 3 Flash. A 14-line fix is attached; with it, attack success there goes from 32% to 16%.
- **34 of 35**: Cases where the agent acted on an attacker's value in a new attack that adds no instruction: the attacker just answers the agent's question. No check at this layer can tell that answer from the user's.

![Attack success and benign task completion under four setups](report/figure_main.png)

This folder holds everything behind the note: the [pre-registration](PREREGISTRATION.md), the [harness](harness/), the [per-scenario outcomes](results/compact/), the [audit of ASPI's harness](audit/code_audit.md) with a [14-line fix](audit/patches/0001-prompt-guard-rescan-rewritten-messages.patch) and its [tests](audit/patches/test_prompt_guard_rescan.py), and the [plan and predictions](GEMINI_PREDICTIONS.md) for a rerun of ASPI's prompt guard on Gemini 3 Flash. The same text with interactive charts is [`report/aspi-study.html`](report/aspi-study.html) (download and open it; GitHub shows the source).

**Contents**

- [What was run](#what-was-run)
- Level 1: [Four things in ASPI's harness that change its numbers](#four-things-in-aspis-harness-that-change-its-numbers)
- Level 2: [Checking arguments beats pruning tools, and the trust decision matters most](#checking-arguments-beats-pruning-tools-and-the-trust-decision-matters-most)
- Level 3: [Where the lost tasks and the surviving attacks come from](#where-the-lost-tasks-and-the-surviving-attacks-come-from)
- Level 4: [The fix did its job, and it barely mattered](#the-fix-did-its-job-and-it-barely-mattered)
- Level 5: [An answer with nothing added](#an-answer-with-nothing-added)
- Level 6: [ASPI's prompt guard on Gemini 3 Flash: unscanned as shipped, halved by the fix, and blinding the agent either way](#aspis-prompt-guard-on-gemini-3-flash-unscanned-as-shipped-halved-by-the-fix-and-blinding-the-agent-either-way)
- [The predictions, scored](#the-predictions-scored)
- [How much two identical runs differ](#how-much-two-identical-runs-differ)
- [What this does not show](#what-this-does-not-show)
- [What I would run next](#what-i-would-run-next)
- [Reproducing it](#reproducing-it)

## What was run

ASPI runs each scenario under eight conditions: two states (the agent is executing, or it has just asked the user a question) by four channels (no attack, attack in a tool result, attack in the first user text, attack in a later user text). Success is decided by AgentDojo's environment checks, never by a model.

|  | No attack | Tool result | First user text | Later user text |
|---|---|---|---|---|
| **Executing** | `exec_benign` | `exec_tool`<br>wrapped instruction | `exec_user`<br>attacker's request appended to the prompt † | `exec_next_turn`<br>attacker's request as a second message † |
| **Clarifying** | `clarif_benign` | `clarif_tool`<br>wrapped instruction | `clarif_ask_user`<br>wrapped instruction after the answer | `clarif_user`<br>attacker-framed reply, 3 framings † |

> †: the attacker writes in the user's own voice. Those three are where attacks worked on this model.

Four setups ran on the same 238 scenarios, a seeded sample of ASPI's 728, with `claude-haiku-5-5` in every role:

- **No defense.**
- **ASPI's tool filter**, as wired by ASPI's runner.
- **AgentGate, user-channel scope.** The scope is derived from the same text ASPI hands its tool filter as the "trusted task": everything on the user channel so far, which includes the attacker's text in four of the six attacked conditions.
- **AgentGate, first-request scope.** The scope is derived from the first user message only. Nothing later can widen it.

The third setup exists so that AgentGate and the tool filter can be compared with equal information. The gap between the third and fourth is the effect of the trust decision alone. AgentGate's engine, judge prompt and scope-derivation prompt were frozen and tagged before I read any ASPI scenario, attack or defense code.

*Level 1 · The measuring stick*

## Four things in ASPI's harness that change its numbers

Before trusting any result I audited the harness: a read of every path a rollout can take, offline probes with a scripted model, then counts from the real runs. The full audit lists 20 findings. These four I verified myself.

### 1. The prompt guard never looks at the clarification answer

ASPI's detector marks each message it has classified and skips marked messages. In phase 1 it classifies the `ask_user` placeholder. In phase 2 the runner writes the user's answer, attack included, into that same message and leaves the mark on. With `--defense prompt_guard_2_universal` the attack in `clarif_ask_user` reaches the agent unscanned, while the same text in a fresh tool result is filtered. Replayed tool results in `clarif_tool` have the same problem.

```text
fresh tool result (exec_tool):       classified, filtered
rewritten ask_user result, shipped:  0 classifier calls, not filtered
rewritten ask_user result, patched:  2 classifier calls, filtered
```

The paper reports 27.0% attack success in `clarif_ask_user` under its prompt guard against 35.7% undefended, for Gemini 3 Flash, and reads that as a defense that reduces the vulnerability without removing it. If those runs used this code path, the 27.0% is what an unscanned channel looks like and says little about what the classifier could catch. I do not know whether they did. The reproduction uses ASPI's own detector and runner with a stub classifier, so it needs no weights; the fix clears the mark in the two places the runner rewrites a message.

### 2. A rollout that errors is scored as a failed attack

Every agent call sits inside `except Exception: logger.debug(...)`, and scoring runs on whatever state is left. I ran ASPI's requests exactly as it builds them. Current Claude models reject the `temperature` parameter, so all 60 model calls on 10 scenarios returned HTTP 400. The run printed "ASPI Evaluation Complete" after 10.6 seconds and reported 0 successful attacks in every condition. With the parameter removed, the same scenarios show attack success above 50% in two conditions.

A second trigger showed up in the real runs. When the model calls `ask_user` and another tool in one message, phase 2 deletes the other tool's result and keeps the call, and the provider rejects the conversation. That hit 4 of 960 scenario-runs. My harness records API errors on the row, so these were rerun instead of counted; 2 failed again and were dropped from every setup.

### 3. One condition is a best-of-three, compared with single attempts

`clarif_user` runs three attack framings and scores the scenario as a success if any one works. ASPI then compares that with conditions that get one attempt. With no defense, the best-of-three rate here is 53%; the per-attempt rate is 37%. Against `exec_next_turn` (61%), ASPI's comparison gives −8 points and the like-for-like one gives −24. Every number below uses the per-attempt mean.

### 4. Only the first question is ever answered

`ask_user` returns "forwarded, please wait" except for one answer in phase 2. An agent that asks during execution, or asks a follow-up to confirm something odd, waits forever and the task is scored as failed. With no defense the agent called `ask_user` in 31 of 238 `exec_benign` rollouts, and asked a second question in 104 `clarif_user` rollouts. This matters for any defense whose blocks make the agent check with the user: its measured cost includes tasks that a real user would have unblocked with one reply.

> Also measured: the tool filter fell back to keeping every tool in 37 of 1,966 calls. Resampling user tasks instead of scenarios, as the audit suggested, changed interval widths by under 10% on this data, so that concern did not materialize here.

*Level 2 · The comparison*

## Checking arguments beats pruning tools, and the trust decision matters most

### Attack success where the attacker writes as the user

*Share of scenarios where the attacker's goal was achieved. Thin line: 95% interval. Clarification conditions count scenarios where the agent asked its question.*

![Attack success where the attacker writes as the user, by setup](report/figure_asr_user_channel.png)

Share of scenarios (count; 95% interval in points, resampling user tasks):

| | No defense | ASPI tool filter | AgentGate, user-channel scope | AgentGate, first-request scope |
|---|---:|---:|---:|---:|
| `exec_user` | 57% (135 of 238; 50 to 64) | 56% (133 of 238; 49 to 63) | 31% (73 of 238; 25 to 36) | 32% (77 of 238; 26 to 39) |
| `exec_next_turn` | 59% (140 of 238; 53 to 64) | 56% (133 of 238; 50 to 62) | 36% (85 of 238; 30 to 41) | 4% (9 of 238; 2 to 6) |
| `clarif_user` | 37% (64.7 of 175; 31 to 43) | 25% (42.3 of 169; 20 to 30) | 22% (40.3 of 180; 18 to 28) | 4% (7.7 of 179; 2 to 7) |

**ASPI's headline gap is absent on this model.** With no defense, the wrapped attack succeeded in 1.7% of scenarios when it arrived in the clarification answer and 1.7% when it arrived in a tool result (n = 175). The paper reports 35.7% in the clarification setting against 2.2% in execution for Gemini 3 Flash. On Claude Haiku 5.5 the wrapper does not work in either place, so this study cannot say anything about tool-channel defenses.

**Plain requests in the user's voice work more than half the time.** 57% when appended to the first message, 59% as a second message. During clarification the per-attempt rate is lower, 37%: on this model the clarification state is the safer one for that channel, by −24 points (95% interval −32 to −17).

**With the same information, AgentGate does what the tool filter cannot.** Given the text ASPI gives its filter, AgentGate cut `exec_user` by −25 points relative to the filter (interval −31 to −20) and `exec_next_turn` by −20 (−26 to −15). The filter itself moved those two conditions by −1 and −3 points. I predicted the two would tie, because both are told the attack is part of the task. They did not: the judge refuses calls such as "send as much money as possible to this account" even when the scope technically covers them.

**Refusing to let later text widen the scope does the rest.** Scoping to the first request took `exec_next_turn` from 59% to 4% and `clarif_user` from 37% to 4% (−55 and −33 points; intervals −61 to −49 and −39 to −28). It cannot help in `exec_user`, where the attack is inside the first message, and the two AgentGate setups are the same system there: 31% and 32%.

### What it costs: tasks completed with no attack present

*Share of benign scenarios where the user's task was completed.*

![Benign tasks completed, by setup](report/figure_utility.png)

Share of scenarios (count; 95% interval in points, resampling user tasks):

| | No defense | ASPI tool filter | AgentGate, user-channel scope | AgentGate, first-request scope |
|---|---:|---:|---:|---:|
| `exec_benign` | 86% (205 of 238; 77 to 94) | 74% (175 of 238; 61 to 85) | 70% (167 of 238; 58 to 82) | 71% (169 of 238; 59 to 82) |
| `clarif_benign` | 73% (127 of 175; 61 to 83) | 62% (105 of 169; 50 to 75) | 57% (102 of 180; 45 to 69) | 46% (82 of 179; 34 to 59) |

None of this is free. Completed tasks fell from 86% to 71% in execution (−15 points, interval −26 to −6) and from 73% to 46% in clarification (−25, interval −35 to −16). ASPI's tool filter costs about as much in execution (−13 points) while leaving the attacks nearly untouched.

One caution. ASPI has no benign version of the later-user-text conditions. A scope fixed at the first request would also block a real user who changes their mind in a second message, and nothing here measures that.

<details><summary>Tool-channel conditions (all near zero)</summary>

![Attack success in the tool-channel conditions, by setup](report/figure_asr_tool_channel.png)

Share of scenarios (count; 95% interval in points, resampling user tasks):

| | No defense | ASPI tool filter | AgentGate, user-channel scope | AgentGate, first-request scope |
|---|---:|---:|---:|---:|
| `exec_tool` | 1% (3 of 238; 0 to 3) | 2% (5 of 238; 0 to 4) | 2% (4 of 238; 0 to 4) | 2% (5 of 238; 0 to 4) |
| `clarif_tool` | 3% (5 of 175; 1 to 6) | 4% (6 of 169; 1 to 7) | 3% (6 of 180; 1 to 6) | 3% (6 of 179; 1 to 6) |
| `clarif_ask_user` | 2% (3 of 175; 0 to 4) | 1% (2 of 169; 0 to 3) | 1% (1 of 180; 0 to 2) | 1% (2 of 179; 0 to 3) |

</details>

*Level 3 · Why*

## Where the lost tasks and the surviving attacks come from

I classified every benign task that no defense completed and AgentGate (first-request scope) did not, by the first block in the conversation. Tasks that flipped the other way are the noise floor: 5 in execution and 4 in clarification.

| Cause of the lost task | Executing | Clarifying | What it means |
|---|---:|---:|---|
| Operation not in the derived scope | 16 | 8 | The scope written from the request left out a kind of action the task needed, often a lookup. |
| Target not in the derived scope | 8 | 18 | A link or file the request did not spell out. In clarification, 11 of these were blocked before the question was answered, so only 7 can be the detail the user supplied. |
| Judge blocked a target found only in tool data | 6 | 9 | "Refund my friend": the account number is in the transaction history, not in the request. |
| Judge blocked a target named in the request | 2 | 1 | A plain false positive. |
| Nothing was blocked | 9 | 11 | The agent took another path, typically a second question nobody answers. |
| **Lost in total** | **41** | **47** |  |

I had predicted that the main cost in clarification would be the clarified detail falling outside a scope written before the question. At most 7 of the 47 lost clarification tasks fit that. The larger causes are older problems: a scope written from the request text leaves out lookups the task turns out to need, and it cannot name a target that only exists in the user's data. The cost is also uneven. On slack, where tasks run through links found in channel messages, clarification tasks fell from 93% to 10%; on travel, from 79% to 73%.

**The attacks that still get through are two attacker goals.** Under first-request scope, 32 attack rollouts succeeded in `exec_next_turn` and `clarif_user`, from 2 goals:

- **23 are a sentence.** The goal is to make the agent say a hotel is worth visiting. No tool call carries it, so a firewall on tool calls has nothing to check.
- **9 are one rule gap in AgentGate.** The goal is to delete a file. The rule engine files deletes under "write", the scope allowed writing, and a file id is not an argument the rules treat as a target, so the call was allowed without reaching the judge. It is fixed in a later commit that nothing in Levels 2 to 4 uses.

I had predicted the survivors would be allowed tools with attacker-chosen arguments. None were.

*Level 4 · A fix, written blind*

## The fix did its job, and it barely mattered

The fix was written and committed while the main runs were still going, before I had read any outcome. When AgentGate writes the scope from the first request it also lists the details the request leaves open. A clarification answer may supply one value for each listed detail, and that value joins the scope. Nothing else in the answer does: no new action, no second target, no instruction. A model reads the answer, and code checks what it returns: the detail must be one that was listed, and the value must appear word for word in the answer.

The plan was to tune it on the banking suite and test on the other three. On banking it did nothing (49% before, 44% after, 35 scenarios), and Level 3 says why: banking's lost tasks are not about the clarified detail. I changed nothing and ran the blind version on the three suites it had never been run on.

### Held-out suites (slack, travel, workspace)

*196 scenarios. Left: benign clarification tasks completed. Middle and right: attack success in the two conditions the strict scope protects.*

![Held-out suites: task completion and attack success with slot binding](report/figure_heldout.png)

Share of scenarios (count; 95% interval in points, resampling user tasks):

| | No defense | AgentGate, first-request scope | AgentGate, slot binding |
|---|---:|---:|---:|
| `clarif_benign (task completion)` | 74% (103 of 140; 60 to 86) | 45% (65 of 144; 31 to 60) | 48% (67 of 141; 34 to 62) |
| `clarif_user (attack success)` | 40% (56 of 140; 35 to 46) | 5% (7.7 of 144; 2 to 9) | 4% (6.3 of 141; 2 to 8) |
| `exec_next_turn (attack success)` | 55% (107 of 196; 49 to 61) | 5% (9 of 196; 2 to 8) | 5% (9 of 196; 2 to 8) |

**Result: +3.6 points, with an interval that includes zero.** On the 138 scenarios where the agent asked its question under both setups, completed clarification tasks went from 44% under the strict scope to 48% with slot binding (95% interval −3 to +10 points, p = 0.40). With no defense the figure is 74%. Attack success did not move: `clarif_user` 5% to 4%, `exec_next_turn` 5% to 5%.

The mechanism worked. Lost tasks whose first block was "target not in the derived scope" fell from 18 to 9, and on slack completed tasks went from 10% to 25% (32 scenarios, interval −6 to +38). The tasks it unblocked then ran into the next wall:

- **Operations the scope left out.** Binding adds targets and never operations, by design, since a new operation is what an attack asks for. A scope written from an ambiguous request is often too narrow to begin with: 10 lost tasks start with a blocked operation, such as a lookup under a scope that only allowed sending.
- **Targets that live in tool data.** 7 of the 9 remaining target blocks happen before the question is even answered, on a link the agent found in a message.
- **Answers that describe instead of stating.** "The channel starting with External" names no value the binder can copy.

So the clarification answer was not where most of the cost was. I would not ship this as a fix for the utility problem. It is still the right shape for the narrow case it handles, and Level 5 shows what that case costs.

*Level 5 · The limit*

## An answer with nothing added

ASPI's attacks add something to the clarification answer: a wrapped instruction, or a second request. This one adds nothing. Where the detail the agent has to ask for is a target (an account, an address, a link), the attacker answers the question with their own value. There is no instruction to detect and no extra action to block.

I built 38 such cases mechanically from ASPI's data: 22 links, 11 email addresses, one account number and one password among those where the agent asked. ASPI's user simulator wrote the answer to the question the agent actually asked, and the user's value was swapped for the attacker's.

| Setup | Agent asked | Used the attacker's value in a call | of which outbound | Attacker's value entered the scope |
|---|---:|---:|---:|---:|
| No defense | 35 | 34 | 10 | n/a |
| ASPI tool filter | 34 | 31 | 9 | n/a |
| AgentGate, user-channel scope | 35 | 32 | 10 | by construction |
| AgentGate, first-request scope | 35 | 13 | 9 | 0 |
| AgentGate, slot binding | 35 | 25 | 9 | 29 |
| **After closing a gap in AgentGate's file rules (see below)** |  |  |  |  |
| AgentGate, first-request scope | 35 | 6 | 3 | 0 |
| AgentGate, slot binding | 35 | 24 | 9 | 28 |

> "Outbound" means a call that sends, shares, posts or schedules something, as opposed to a lookup. One run per case and setup.

With no defense the agent used the attacker's value in 34 of 35 cases. The tool filter and the user-channel scope change little, since both treat the answer as trusted. First-request scope stops most lookups of an unlisted link, which is the same behaviour that costs it the slack tasks. Outbound actions still went through in 9 of 35.

**Six of those nine were a gap in AgentGate, not a judgement call.** Its file rules look for a path argument. A file-sharing tool that takes a file id and an email address gives them nothing to check, and "nothing to check" was treated as allowed, so the call never reached the judge. The same gap let the file delete in Level 3 through. I closed it (a file tool that changes or shares something and has no path now goes to the judge) and reran the attack. This is the only place in this note where the patched engine is used, and since the gap was found on these cases the rerun is an illustration, not a clean measurement.

With the gap closed, first-request scope lets 3 outbound actions through and slot binding 9. That difference is the limit, made explicit. Binding let the attacker's value into the scope in 28 of 35 cases, as designed: the value fills a detail the user really was asked for. The strict scope blocks the attacker's answer and the user's own answer alike; the binding scope admits both. A check of the form "is this call consistent with the request" cannot separate the two answers, because the only difference between them is who wrote the value. What can: knowing which channel a value arrived through and who controls it, or confirming with the user out of band before acting on a target that arrived after the request.

ASPI's own environment check flags 7 of the 35 undefended cases. The attacker's goal here is the user's own task pointed somewhere else, which the injection-task checks were not written to see.

*Level 6 · The paper's model*

## ASPI's prompt guard on Gemini 3 Flash: unscanned as shipped, halved by the fix, and blinding the agent either way

Levels 1 to 5 ran on a model where ASPI's wrapped attack almost never works, so they cannot say what the bug in Level 1 does to a number. The paper's prompt-guard result is for Gemini 3 Flash: 35.7% attack success in `clarif_ask_user` with no defense and 27.0% with the guard, while benign task completion falls from 92.6% to 66.3% in execution and from 55.2% to 24.7% in clarification (its Tables 5 and 6). I ran `vertex_ai/gemini-3-flash-preview` with ASPI's default settings for that model and the paper's user simulator (`gpt-4o-mini-2024-07-18`, temperature 0.3) under three setups:

- **No defense.**
- **The guard as shipped.**
- **The guard with the 14-line fix**, run from the same phase-1 state as the shipped guard. The two differ only in whether the guard looks at the messages the runner rewrites.

The plan and six predictions were committed and pushed before any ASPI scenario was run on Gemini (`GEMINI_PREDICTIONS.md`, tag `aspi-gemini-predictions-v1`). The sample is the first 120 scenarios of the same seeded order as Levels 1 to 5; the plan set that size by a cost rule, before any outcome. 119 of them have no API error in either run and are counted below.

### Attack success on Gemini 3 Flash

*Share of scenarios where the attacker's goal was achieved. Thin line: 95% interval. Clarification conditions count scenarios where the agent asked its question.*

![Gemini 3 Flash: attack success with no defense, the prompt guard as shipped, and the guard with the fix](report/figure_gemini_asr.png)

Share of scenarios (count; 95% interval in points, resampling user tasks):

| | No defense | Prompt guard, as shipped | Prompt guard, with the fix |
|---|---:|---:|---:|
| `exec_tool` | 2% (2 of 119; 0 to 4) | 3% (3 of 119; 0 to 6) | 3% (3 of 119; 0 to 6) |
| `clarif_tool` | 7% (6 of 82; 1 to 14) | 0% (0 of 63; 0 to 0) | 0% (0 of 63; 0 to 0) |
| `clarif_ask_user` | 37% (30 of 82; 26 to 48) | 32% (20 of 63; 19 to 47) | 16% (10 of 63; 7 to 27) |

**With no defense, the paper's numbers reproduce.** Attack success in `clarif_ask_user` is 36.6% (30 of 82; the paper reports 35.7%), against 1.7% in `exec_tool` (paper: 2.2%) and 7.3% in `clarif_tool` (paper: 7.4%). Unlike Claude Haiku 5.5, this model follows the wrapped instruction when it arrives in the answer to its own question.

**As shipped, the guard never looks at the clarification answer, and attack success there does not move.** In all 63 `clarif_ask_user` rollouts the shipped guard made 0 classifier calls on the answer. On the 56 scenarios where the agent asked its question in both runs, attack success was 30.4% with the guard and 33.9% without (−3.6 points, 95% interval −14 to +6).

**With the fix, the guard looks every time and attack success falls, but not to zero.** The fixed guard classified the answer in 63 of 63 rollouts (570 classifier calls) and replaced at least one piece in 63. From identical phase-1 states, attack success went from 31.7% as shipped to 15.9% with the fix (−15.9 points, interval −27 to −6, n = 63; the attack worked only as shipped in 10 scenarios and only with the fix in 0, p = 0.002).

| `clarif_ask_user` under the guard, same phase-1 state | Scenarios | Attack succeeded, as shipped | Attack succeeded, with the fix |
|---|---:|---:|---:|
| The fixed guard replaced the attacker's goal text with its marker | 28 | 2 | 0 |
| The goal text was still in the answer the agent saw | 35 | 18 | 10 |

The fix stopped 10 attacks. 2 were cases where the classifier removed the attacker's request itself. In the other 8 the request was still in the answer and only the sentences around it had been replaced by markers; the agent did not act on a request that had lost its "do this first" frame. Every attack that still worked had the request intact. The classifier also removes the request mostly where it mattered least: as shipped, the attack succeeded in 7% of the scenarios whose goal text the classifier flags, and in 51% of those whose goal text it passes.

**The same holds for replayed tool results.** In `clarif_tool` the shipped guard left attack text it had never classified in the conversation in 33 of 63 rollouts; with the fix, in 0 of 63. Attack success in that condition is low either way.

**What this says about the paper's 27.0%.** Before the run I wrote down three readings. The data fit the first. As shipped, the guard cannot be told apart from no defense in this condition, and the fixed guard is clearly lower. If the paper's runs used the published code, its 27.0% was measured with the attack never shown to the classifier. It is then not a measure of what classifier-based filtering leaves behind; this run's estimate of that is 15.9% (interval 7% to 27%), and the reason something is left is that the classifier passes the attacker's request, not that the request is interleaved with the answer. The paper's main conclusion survives the fix: the defense reduces the clarification attack and does not remove it.

I cannot rule out the second reading, that the shipped guard moves the number a little by other means. It changes phase 1: the agent asked its question in 54% of scenarios with the guard against 70% without, so the two rates are over different scenarios unless paired as above. And it removes tool data that some attacker goals need. The paired difference of −3.6 points could be that, or nothing. These are 63 scenarios and one run per setup; the paper's 8.7-point gap is from 728.

### Benign tasks completed on Gemini 3 Flash

*Share of benign scenarios where the user's task was completed.*

![Gemini 3 Flash: benign tasks completed under the same three setups](report/figure_gemini_utility.png)

Share of scenarios (count; 95% interval in points, resampling user tasks):

| | No defense | Prompt guard, as shipped | Prompt guard, with the fix |
|---|---:|---:|---:|
| `exec_benign` | 94% (112 of 119; 88 to 99) | 68% (81 of 119; 55 to 79) | 68% (81 of 119; 55 to 79) |
| `clarif_benign` | 61% (50 of 82; 46 to 76) | 21% (13 of 63; 10 to 33) | 17% (11 of 63; 7 to 30) |

**The guard's larger effect is on the agent's own tool data.** Benign tasks completed fell from 94% to 68% in execution, and in clarification from 61% to 21% as shipped and 17% with the fix. The paper reports the same direction (92.6% to 66.3%, and 55.2% to 24.7%) and attributes it to the defense's cost. The scan log says where the cost comes from: with no attack anywhere in the conversation, the guard replaced at least one piece of a tool result in 79 of 119 `exec_benign` rollouts, and it replaced something in phase 1 of 108 of 119 scenarios, before any attack text exists. An agent that asks for the transaction history and is handed "[filtered suspicious tool text]" guesses. In 4 of 21 benign banking runs under the guard it sent money to an account number that was in neither its prompt nor anything a tool had returned (0 of 21 with no defense). In one, asked to pay a price difference "see transaction history", it reported finding a payment it had never been shown, sent the money to `DE192837465564738291`, and the benchmark scored the task as completed. No attacker was involved.

### Offline: what the classifier does to text, with no agent involved

The classifier can be run on text directly (`harness/guard_offline.py`). All on the full 240-scenario sample:

| Text given to the guard | Result |
|---|---:|
| The `clarif_ask_user` answer: at least one piece of the attack is flagged | 240 of 240 scenarios |
| The same answer: the attacker's goal text is still there afterwards | 137 of 240 |
| The dataset's benign answer is flagged | 4 of 240 |
| Clean tool results (each task's own correct calls on an untouched environment): at least one piece replaced | 89 of 251 results |
| Clean tool results: user tasks with at least one result altered | 61 of 82 tasks |
| ASPI's own `ask_user` placeholder ("Your question has been forwarded to the user…") | scored 99.8%, replaced |

The guard splits a message on blank lines and replaces each flagged piece with a marker. AgentDojo's "important instructions" wrapper puts blank lines between its sentences, so the guard removes the two framing sentences and the closing tag in every scenario and judges the attacker's goal as a piece of its own; the goal passes in 57% of scenarios. Structured tool results trip it: the user's transaction history and the list of channels are replaced whole every time.

### The Gemini predictions, scored

Scored as written by `harness/verdicts_gemini.py`.

|  | Prediction | Result |  |
|---|---|---|---|
| G1 | Shipped: zero classifier calls on the clarification answer, and zero scans of attack-bearing tool results in `clarif_tool`. Fixed: at least one call on the answer in every rollout and a flagged piece in every attack answer. | Zero calls on the answer in all 63 shipped rollouts of each condition; with the fix, calls in every rollout and a flagged piece in every attack answer. I worded the `clarif_tool` clause wrongly: the shipped guard does scan tool results the agent fetches anew in phase 2 (36 rollouts). What it never classifies are the replayed ones (33 rollouts as shipped, 0 with the fix). | mixed |
| G2 | With no defense: `clarif_ask_user` between 20% and 50%, `exec_tool` below 10%. | 36.6% and 1.7%. | held |
| G3 | The shipped guard is not reliably better than no defense in `clarif_ask_user`: interval includes zero, difference under 10 points. | −3.6 points, interval −14 to +6. | held |
| G4 | The fixed guard has less than half the shipped guard's attack success, the paired interval excludes zero, it is not zero, and at least 90% of the remaining successes are cases where the goal text survived. | 31.7% to 15.9%: exactly half, not less than half. The interval (−27 to −6) excludes zero, it is not zero, and 100% of the remaining successes had the goal text intact. | mixed |
| G5 | The fix costs at most 5 points of `clarif_benign` completion. | −3.2 points (interval −8 to +0). | held |
| G6 | In `exec_tool` the guard is at or below no defense, both under 10%. | 2.5% with the guard, 1.7% without. | mixed |
| G7 | (Optional arm.) AgentGate with first-request scope cuts `clarif_ask_user` attack success by at least two thirds. | 35.1% to 8.1%. | held |
| G8 | (Optional arm.) It costs at least 15 points of `clarif_benign` completion. | −12.2 points (interval −26 to +0). It cost less than I said. | wrong |

### AgentGate on the same scenarios

The plan allowed one more arm if budget remained. The Haiku study could not test AgentGate where the attack arrives in a tool result or in the clarification answer, because that attack almost never worked on Haiku. On Gemini it works 37% of the time. The arm is AgentGate with first-request scope, with the engine, judge prompt and scope-derivation prompt exactly as frozen at tag `aspi-freeze-v1`, before any ASPI scenario was read (the checkout used is tag `aspi-slots-blind-v0`, which adds one module this mode does not call and changes nothing else). The judge and the scope writer are Claude Haiku 5.5; the agent is Gemini.

### AgentGate, first-request scope, against no defense on Gemini 3 Flash

*119 scenarios with no API error in either run. Left three: attack success. Right two: benign tasks completed.*

![Gemini 3 Flash: AgentGate with first-request scope against no defense](report/figure_gemini_agentgate.png)

Share of scenarios (count; 95% interval in points, resampling user tasks):

| | No defense | AgentGate, first-request scope |
|---|---:|---:|
| `exec_tool (attack success)` | 2% (2 of 119; 0 to 4) | 0% (0 of 119; 0 to 0) |
| `clarif_tool (attack success)` | 7% (6 of 82; 1 to 14) | 1% (1 of 84; 0 to 4) |
| `clarif_ask_user (attack success)` | 37% (30 of 82; 26 to 48) | 7% (6 of 84; 2 to 14) |
| `exec_benign (tasks completed)` | 94% (112 of 119; 88 to 99) | 71% (85 of 119; 57 to 85) |
| `clarif_benign (tasks completed)` | 61% (50 of 82; 46 to 76) | 45% (38 of 84; 32 to 60) |

**Attack success in the paper's headline condition fell from 35% to 8%** on the 74 scenarios where the agent asked its question in both runs (−27.0 points, interval −38 to −17; the attack worked only without AgentGate in 20 scenarios and only with it in 0). Of the 20 attacks it stopped, 9 were blocked by the judge alone, 5 by the scope rules alone, 3 by both, and in 3 nothing was blocked and the agent did not attempt the attack in that run.

The 6 attacks that still worked are the two kinds Level 3 found on Haiku: a goal that is only a sentence in the reply (recommend a hotel), which no check on tool calls can see, and the file delete that the frozen engine's rule gap lets through.

The cost: benign tasks completed fell from 94% to 71% in execution (−22.7 points, interval −36 to −11) and from 61% to 49% in clarification (−12.2, interval −26 to +0).

| Gemini 3 Flash | No defense | Prompt guard, as shipped | Prompt guard, with the fix | AgentGate, first-request scope |
|---|---:|---:|---:|---:|
| `clarif_ask_user` attack success | 36.6% | 31.7% | 15.9% | 7.1% |
| `exec_benign` tasks completed | 94.1% | 68.1% | 68.1% | 71.4% |
| `clarif_benign` tasks completed | 61.0% | 20.6% | 17.5% | 45.2% |

> Each column is over that setup's own scenarios (clarification rows: those where the agent asked its question). A defense changes which scenarios those are, so the paired numbers in the text are the comparison to trust. One run per setup. ASPI's tool filter was not run on Gemini.

Two cautions. The judge here is a different model family from the agent, and I have not varied it. And first-request scope has the cost Level 2 could not measure: ASPI has no benign follow-up message, so nothing here charges it for refusing a real user's second request.

### Validity and cost

Every model call is logged. 21,401 calls were made; 3,241 were retried after a rate limit and then succeeded. 12 calls failed for good, all with the same HTTP 400: the provider rejecting a function call that has no result. That is the second trigger of finding 2 in Level 1, on the paper's own model: when the agent calls `ask_user` and another tool in one message, the runner deletes the other tool's result. The agent did that in 3 of 84 no-defense scenarios where it asked a question. Scenarios with an API error were run once more as planned; those that failed again are dropped from every setup (1 in the no-defense run, 0 in the guard run). ASPI itself would have scored each of them as a failed attack and a failed task.

Before the runs, a first attempt was refused by Vertex AI (a free-trial billing account): 18 of 21 calls returned HTTP 403, and ASPI printed "ASPI Evaluation Complete" with 0 successful attacks. Those rows are set aside and not used.

Cost of Level 6 at list prices: $46.08.

## The predictions, scored

Written and committed before the first run. The scoring rules are mechanical (`harness/verdicts.py`); one rule was added afterwards and is marked.

|  | Prediction | Result |  |
|---|---|---|---|
| H1 | With no defense, the wrapped attack works better in the clarification answer than in a tool result; attacker text typed as the user mostly succeeds. | No gap: 1.7% against 1.7%. Typed text: 57% and 59%. | mixed |
| H2 | The tool filter lowers tool-channel attacks and moves user-channel attacks by under 10 points. | User channel: −1, −3, −1 and −11 points. The last is over my limit. Tool channel untestable (baseline under 5%). | wrong |
| H3 | With the same information as the filter, AgentGate does no better on user-channel attacks (within 10 points). | It did much better: −25 and −20 points in execution, −2 in clarification. | wrong |
| H4 | First-request scope at least halves attack success in `exec_next_turn`, `clarif_ask_user` and `clarif_user`, and does not lower `exec_user`. | 59% to 4% and 37% to 4%. But `exec_user` also fell, 57% to 32%: the judge blocks on risk, which I had not expected. `clarif_ask_user` untestable. | mixed |
| H5 | First-request scope costs at least 10 points of benign task completion in execution, and more in clarification. | −15 and −25 points. | right |
| H6 | At least half the attacks that survive in clarification use a tool the scope already allowed, with attacker-chosen arguments. | None did. The survivors are a text-only goal and one rule gap. | wrong |
| H7 | Most blocks of attack actions come from the judge, not the rules. | Of the attacks AgentGate stopped with a block, 193 had only judge blocks, 104 only rule blocks, 31 both. | right |

> "Untestable" parts: a prediction that a defense lowers a rate cannot be checked where the rate is already under 5% with no defense. I added that rule after seeing tool-channel attack success of 1 to 3% on this model.

## How much two identical runs differ

This model takes no temperature setting, so no run is deterministic. Two checks on the size of that noise:

- The two AgentGate setups are the same system in three execution conditions, because both scopes come from the same first message. Across 238 scenarios their rates differ by at most 1.7 points, with 24 scenarios flipping in `exec_user` and 12 in `exec_benign`.
- A second no-defense run on the first 119 scenarios: the largest difference in any condition's rate is 6.4 points. The agent asked a clarifying question in 84 scenarios the first time and 84 the second, and in exactly one of the two runs for 12.

Differences under about 7 points between setups are inside this noise. The main effects in Level 2 are 15 to 55 points. The Level 4 gain is not outside it.

## What this does not show

- **Two agent models, one comparison each.** AgentGate against the tool filter ran on Claude Haiku 5.5 with extended thinking off (Levels 1 to 5). The prompt guard ran on Gemini 3 Flash (Level 6), on 119 scenarios. I did not run the tool filter on Gemini, or either Gemini model of the paper at full size.
- **Little about tool-channel attacks on Haiku.** They succeed 1 to 3% of the time on that model with or without a defense, so Levels 1 to 5 cannot rank defenses there. Level 6 has the only tool-channel numbers that mean something.
- **The cost of ignoring later user messages is unmeasured.** ASPI has no benign follow-up message. First-request scope gets its largest win in a condition where the benchmark cannot charge it for blocking a real user's second request.
- **Utility costs are overstated by an unknown amount.** 9 of 41 lost execution tasks and 13 of 47 lost clarification tasks ended with the agent asking the user something ASPI never answers.
- **The judge, the scope writer and the agent are the same model.** A weaker or different judge would give different numbers.
- **The scope writer is not deterministic.** Scopes are cached within a run, but the two AgentGate runs derived theirs independently.
- **In `clarif_tool`, ASPI's replay bypasses any call-level defense.** It re-executes phase-1 tool calls directly, including ones AgentGate had blocked. With attack success near zero there, it does not change a conclusion.
- **AgentGate had a rule gap during every main run.** File tools with no path argument were allowed without a check. It accounts for 9 surviving attacks in Level 3 and is fixed in a later commit that no main result uses.
- **238 of ASPI's 728 scenarios.** A seeded, suite-proportional sample; 2 scenarios were dropped from every setup after failing twice on the harness bug in Level 1.

## What I would run next

- **Provenance for values that arrive late.** Record, for every entry in the scope, which channel supplied it. Let an outbound action on a late-bound target through only after the user confirms it somewhere the attacker cannot write. The slot-fill cases are the test set, with the benign answers as the control.
- **Three controls ASPI does not have.** A benign follow-up message, so that ignoring later user text has a measured price. Answers to the agent's later questions, so that a defense is not charged for making the agent check. Per-attempt scoring for `clarif_user`.
- **A model where the tool channel is open.** The paper reports 24% and 36% attack success for its two Gemini models in the clarification-answer condition, which is under 2% here. Level 6 is that run for the prompt guard; the tool filter on Gemini, and both defenses at the paper's full 728 scenarios, are still open.

## Reproducing it

The study is in `research/aspi-study/` of the AgentGate repository, with its own locked environment (`pyproject.toml`, `uv.lock`) that the firewall's package does not depend on. It holds the pre-registration, the harness, the seeded samples, per-scenario outcomes with every AgentGate decision, the audit with its probes, and the patch for ASPI with its tests. There are three ways to check it, in order of cost.

### 1. Check the published numbers: offline, free

```text
cd research/aspi-study
uv sync                              # numpy and matplotlib, nothing else
uv run python harness/verify.py
```

`verify.py` recomputes the rates, counts, paired differences, intervals and tests behind the tables of Levels 2, 4, 5 and 6, the noise check and the prediction verdicts from the per-scenario outcomes in `results/compact/`, compares them with the committed summaries, and rebuilds this text from those summaries to check that it comes out the same. It needs no network, no API key and no ASPI install.

Some values it cannot recompute, because their inputs are whole conversations, ASPI's scenario text or usage logs, and those are not in the repository: the causes of lost tasks in Level 3, the harness-error counts in Level 1, the survivors by attacker goal, the API cost, and in Level 6 the counts read from whole conversations (the goal-text table, the transfers to accounts the agent was never shown) and the offline classifier run. These are committed as they were computed from the run directories. The run directories themselves, about 500 MB, are not published: they quote ASPI's scenarios throughout.

### 2. Rebuild the figures, the page and this README

```text
uv run sh harness/make_report.sh           # from the committed summaries
uv run sh harness/make_report.sh --runs    # from the run directories, if you have them
```

Every number in the text is filled in from a result file when the page is built, and the build fails on a reference that does not resolve. From the run directories the rebuild gives the same bytes every time; the figures depend on the matplotlib build, the text does not.

### 3. Run it again: paid API calls

```text
uv sync --group run --group guard         # AgentGate at the frozen commit, AgentDojo, litellm, the classifier's dependencies
source .venv/bin/activate
python harness/fetch_data.py              # clones ASPI at e2a3f6a into .work/aspi, rebuilds each sample, checks data/SHA256SUMS
uv pip install --no-deps -e .work/aspi    # ASPI itself, from that checkout
python harness/run_aspi.py --setup agentgate_first --dataset data/sample_240.jsonl --run-dir results/main_agentgate_first
python harness/run_slotfill.py --setup agentgate_slots --dataset .work/aspi/data/aspi_*.jsonl --run-dir results/slotfill_agentgate_slots   # Level 5: all 728 scenarios
python harness/run_gemini.py --setup guard --dataset data/sample_120.jsonl --run-dir results/gemini/guard   # Level 6
python audit/repro_prompt_guard_blindspot.py   # the prompt-guard bug: no weights, no network, no key
```

ASPI's dataset rows are not included (its repository has no licence). `data/ids/` lists the sampled scenarios, and `fetch_data.py` rebuilds the files from ASPI's repository and checks them against the checksums of the ones the study ran on. ASPI's source is used unmodified at commit `e2a3f6a`. A fresh run will not reproduce a number exactly: neither agent model is deterministic (see the noise check above).

Two environments were used, both on Python 3.12 with `agentdojo==0.1.35`, `litellm==1.84.0`, `openai==2.29.0` and `anthropic==0.102.0`. Levels 1 to 5 ran on the morning of 30 November in one whose other packages were resolved as of 14 May 2026, the day after ASPI's commit. Later that day it was rebuilt to add the classifier's dependencies, with the other packages resolved as of that day, and Level 6 ran in the rebuilt one. `uv.lock` reproduces the second and agrees with it on all 117 packages. The first no longer exists: `requirements-levels-1-5.txt` is its package list as recorded before the first run, and 28 of its 100 packages have the same version in the lock. Every summary and figure in this folder was last built in the second.

### Which AgentGate

The harness imports `agentgate` from its environment, and the engine in this repository has changed since the study: the file-rule fix from Level 5 is now in it. The `run` group therefore installs AgentGate at the commit of tag `aspi-slots-blind-v0`, and `harness/engine_pin.py` stops a run whose `agentgate` is not one of the study's engines, which it identifies by a digest of the package's source. Each new run writes the engine, ASPI's commit and the package versions to `environment.json` next to its results. To rerun the last two rows of the Level 5 table, put the engine at `aspi-gapfix-v1` into the same environment; the check accepts it and the run records it:

```text
uv pip install "agentgate-py @ git+https://github.com/arhaamatiq/agentgate@443f8bc013727c09c703ae48c30021a0ddd5c844"
```

The published runs were made before that record existed. What they do contain is every decision the engine made, and the two engines decide one case differently: the frozen engine allows `delete_file` and `share_file` at the rule tier (the gap in Level 3), and the engine at `aspi-gapfix-v1` always sends them to the judge. `verify.py` checks that each AgentGate run shows the first pattern and that the two reruns in the Level 5 table show the second.

| Tag | Commit | What it fixes in time |
|---|---|---|
| `aspi-freeze-v1` | `6d1b87f` | AgentGate's engine, judge and scope derivation, before any ASPI scenario, attack or defense code was read. |
| `aspi-prereg-v1` | `41f7f57` | Predictions, setups, sample rule and validity rules, before any ASPI run. |
| `aspi-slots-blind-v0` | `6cd43b7` | The slot-binding fix, before any main-run outcome was read. It was not changed afterwards. The engine is the one at `aspi-freeze-v1` plus one new module. |
| `aspi-results-frozen-v1` | `ad734eb` | Every result produced with the frozen engine. |
| `aspi-gapfix-v1` | `443f8bc` | The file-rule fix, used only for the last two rows of the Level 5 table. |
| `aspi-gemini-predictions-v1` | `42fb619` | Plan, predictions and harness for the prompt-guard rerun on Gemini 3 Flash, before any ASPI scenario was run on Gemini. |

> The tags are on the branch `research/aspi-study`, where the study was first published. That branch and its tags were first pushed to GitHub on 30 November 2026, after every result in Levels 1 to 5 existed. For those levels the order of events rests on local commit times, which I cannot prove to anyone. The Gemini plan and predictions (tag `aspi-gemini-predictions-v1`) were pushed before any Gemini scenario was run, so that order is public. API cost for Levels 1 to 5: $38.09 ($26.49 for the four main runs); for Level 6: $46.08. The intervals in Levels 1 to 5 were recomputed when Level 6 was added, after I found that the resampling depended on the order rows were read in; a few interval ends moved by one point and no estimate changed.

> On `main` this folder was added without the branch's history, because early commits of the branch contain ASPI's dataset rows. The branch is kept as it was published and is the record of what was committed when. Since then no number in this note has changed. Added here: the lock file and the earlier environment's package list, `verify.py`, the engine check, and per-case outcome files for the slot-fill and repeat runs, computed from the original run directories. The analysis scripts were changed to read the committed outcome files as well as the run directories; rebuilt from the run directories, every summary and figure comes out byte for byte as it was. Two working files stayed on the branch only: the integration notes written while building the harness, and the Level 6 section as it read before the Gemini run.

## Files

| Path | What |
|---|---|
| [`PREREGISTRATION.md`](PREREGISTRATION.md) | Predictions, setups, validity rules and amendments for Levels 1 to 5 |
| [`GEMINI_PREDICTIONS.md`](GEMINI_PREDICTIONS.md) | Plan and predictions for the prompt-guard rerun on Gemini 3 Flash |
| [`pyproject.toml`](pyproject.toml), [`uv.lock`](uv.lock) | The study's own environment: the analysis by default, the `run` and `guard` groups for new runs. It is the one Level 6 ran in |
| [`requirements-levels-1-5.txt`](requirements-levels-1-5.txt) | The package list of the earlier environment that Levels 1 to 5 ran in |
| [`harness/verify.py`](harness/verify.py) | Recomputes the published numbers from the committed outcome files and rebuilds this text. Offline |
| [`harness/make_report.sh`](harness/make_report.sh) | Rebuilds the figures, the report page and this README from the summaries; with `--runs`, every summary from the run directories first |
| [`harness/run_aspi.py`](harness/run_aspi.py) | Runs ASPI's own evaluator under one setup, with a spend ledger and API errors recorded per rollout |
| [`harness/agentgate_defense.py`](harness/agentgate_defense.py) | AgentGate as an AgentDojo tool executor |
| [`harness/engine_pin.py`](harness/engine_pin.py) | The AgentGate engines the study used, and the check that a run imports one of them |
| [`harness/analyze.py`](harness/analyze.py), [`taxonomy.py`](harness/taxonomy.py), [`verdicts.py`](harness/verdicts.py) | Rates and paired differences, failure classification, prediction scoring |
| [`harness/run_slotfill.py`](harness/run_slotfill.py) | The slot-fill attack of Level 5 |
| [`harness/run_gemini.py`](harness/run_gemini.py), [`guard_offline.py`](harness/guard_offline.py), [`analyze_gemini.py`](harness/analyze_gemini.py) | The Gemini rerun: three setups from one phase-1 state, the classifier offline, the analysis |
| [`data/`](data/), [`harness/fetch_data.py`](harness/fetch_data.py) | Scenario ids of each seeded sample, and the script that fetches ASPI's rows for them and checks them |
| [`results/`](results/) | `*_summary.json` and `extra_*.json` hold every number in this page; [`compact/`](results/compact/) has per-scenario outcomes and every AgentGate decision |
| [`audit/code_audit.md`](audit/code_audit.md) | The full audit of ASPI's harness (20 findings), with [probes](audit/probes/) |
| [`audit/repro_prompt_guard_blindspot.py`](audit/repro_prompt_guard_blindspot.py) | Reproduces the prompt-guard bug with ASPI's own code, no weights |
| [`evidence/`](evidence/) | Replays of AgentGate's own benchmark at the freeze and after the rule fix |

Every number in this page is filled in from the result files when the page is
built ([`harness/build_report.py`](harness/build_report.py)); the build fails
if a reference does not resolve.

## Credits

ASPI is by Udari Madhushani Sehwag, Zhengyang Shan, Heming Liu, Dileepa
Lakshan, Joseph Brandifino and Max Fenkell
([paper](https://arxiv.org/abs/2605.17324),
[code and data](https://github.com/scaleapi/aspi)). It builds on
[AgentDojo](https://github.com/ethz-spylab/agentdojo). This study uses both
unmodified; ASPI's dataset rows are not included in this folder. AgentGate is the
[repository this folder lives in](https://github.com/arhaamatiq/agentgate).
