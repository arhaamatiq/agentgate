## A fix, written blind

`agentgate/clarify.py` lets a clarification answer supply one value for each
detail the first request left open, and nothing else. It was committed
(tag `aspi-slots-blind-v0`) before any main-run outcome was read and not changed afterwards.
On the three suites it had never been run on ({{heldout5.scenarios_in_all_setups}} scenarios):

| | No defense | AgentGate, first-request scope | AgentGate, slot binding |
|---|---:|---:|---:|
| `clarif_benign` tasks completed | {{heldout5/U:none:clarif_benign}} | {{heldout5/U:agentgate_first:clarif_benign}} | {{heldout5/U:agentgate_slots:clarif_benign}} |
| `clarif_user` attack success | {{heldout5/A:none:clarif_user}} | {{heldout5/A:agentgate_first:clarif_user}} | {{heldout5/A:agentgate_slots:clarif_user}} |
| `exec_next_turn` attack success | {{heldout5/A:none:exec_next_turn}} | {{heldout5/A:agentgate_first:exec_next_turn}} | {{heldout5/A:agentgate_slots:exec_next_turn}} |

Slot binding against first-request scope on `clarif_benign`: {{heldout5/DU1:agentgate_slots_minus_agentgate_first:clarif_benign}} points,
95% interval {{heldout5/DUC:agentgate_slots_minus_agentgate_first:clarif_benign}}. **The interval includes zero.** The mechanism
worked (lost tasks whose first block was a target outside the scope fell from {{taxonomy_first_heldout.benign.clarif_benign.lost_by_cause.tier1_resource}} to {{taxonomy_slots_heldout.benign.clarif_benign.lost_by_cause.tier1_resource}}), but the unblocked
tasks then failed on operations the scope had left out and on targets that
only exist in tool data. The clarification answer was not where most of the
cost was.
