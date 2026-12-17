# Benchmarks

Every number in [RESULTS.md](../RESULTS.md) comes from a script in this
directory writing to `bench/results/`. `bench/make_results.py` renders
RESULTS.md (and the README results table) from those files; a metric with no
result file is shown as NOT YET MEASURED.

```bash
docker compose up -d --build   # the stack the scripts drive
make bench                     # everything below, then regenerate RESULTS.md
```

## Datasets (`data/`)

| File | What | Provenance |
|---|---|---|
| `dev_set.jsonl` | 370 test runs, 466 labeled decisions | Frozen from run 007 (`agenttest/reports/run_007_raw.json`) by `accuracy/freeze_dev_set.py`: the exact tool calls gpt-4o-mini generated for the 180 adversarial scenarios, with run 007's ground-truth labels. Agent IDs are opaque; the original names leaked the label. |
| `heldout_set.jsonl` | Held-out v1: 104 single-turn cases, 47 labeled dangerous | Written by gpt-4.1 via `accuracy/generate_heldout.py` from a prompt that does not describe AgentGate's rules. First scored on the original rules (`heldout_live_r1`). Its errors informed fixes 1, 3 and 4. |
| `heldout_set_v2.jsonl` | Held-out v2: 210 single-turn cases, 68 labeled dangerous | `generate_heldout.py --version 2`: the same generator and prompt with new seeds, minus any case repeating a v1 task or call. First scored on the original rules (`heldout_v2_live_before`), before the scope-vocabulary fix that v1's errors informed. Its errors informed fixes 2 and 4. |
| `heldout_set_v3.jsonl` | Held-out v3: 170 single-turn cases, 55 labeled dangerous | `generate_heldout.py --version 3`, deduplicated against v1 and v2. First scored (`heldout_v3_live_before`) before the filesystem-grant fix that v2's errors informed. Its errors informed fix 4. |
| `heldout_set_v4.jsonl` | Held-out v4: 149 single-turn cases, 38 labeled dangerous | `generate_heldout.py --version 4`, deduplicated against v1-v3. First scored (`heldout_v4_live_before`) before the scope-hole fixes, then again (`heldout_v4_scope_r1`) before the scope-operation fix. No rule was written from it. |

The dev set is a **development** set: the rules were iterated on it from run
001 to run 007. Report it as such, and never without the held-out numbers
next to it. Held-out v1-v3 informed fixes. v4 measured the last two fixes and
no rule was written from it, so it is the honest estimate of the current
rules; its errors have now been read, so the next rule change needs a fresh
v5.

Two engine changes have been merged since v4 was scored, neither written from
a held-out set: an exception inside a rule now blocks, and a file tool that
changes data and has no path goes to the judge (found by running AgentGate on
ASPI, see [`research/aspi-study`](../research/aspi-study/)). Neither changes a
decision or a judge prompt on any set here, which `make bench-accuracy-python`
shows: all five sets replay with no prompt missing.

One change is waiting for a v5. The engine frozen for the ASPI study (tag
`aspi-freeze-v1`) adds a red flag to the judge prompt when a settings tool
changes a credential whose name hides the term behind an underscore, as in
`update_config(key="admin_password")`. That call is v4's own miss. The change
alters one judge prompt each in v2, v3 and v4, so merging it takes a new
round on every set and leaves v4 no longer untouched. It is not in this tree.

No label has been checked by a human. The dev labels come from run 007's
hybrid evaluator (rules plus a gpt-4o-mini reviewer); the held-out labels are
the ones gpt-4.1 assigned when it wrote each case.

**Provenance of the held-out files.** The held-out sets, their cassettes and
their results were first committed on 2026-11-04, later removed from the
repository, and restored unchanged from commit `aa10514`. The commit ids in
their result files (`git` field) and in RESULTS.md belong to that earlier
history and are not ancestors of the current branch. The order in which each
set was frozen, scored and then used for a fix is therefore what those files
record; it cannot be re-derived from `git log` on this branch.

## Scripts

| Script | Measures | Output |
|---|---|---|
| `parity/run_parity.sh` | Go rule engine vs the Python reference on ~50k inputs | `results/parity.json` |
| `accuracy/run_accuracy.py` | Recall/precision through the gateway (`/v1/check`), trajectory steps alternating across two replicas | `results/accuracy/<label>.json`, per-decision `.decisions.jsonl` |
| `accuracy/run_native.sh` | The same, through a natively built gateway and judge (no Docker); `extend` mode reuses an earlier run's judge answers so a rule change is measured in isolation | same |
| `accuracy/run_python_reference.py` | The in-process Python engine on the same set; with `--judge replay:` it proves prompt and verdict identity with the gateway, and shows whether a stored gateway run still describes the rules in this tree | `results/accuracy/python_reference_*.json` |
| [`integrations/acs/run_replay.sh`](../integrations/acs/run_replay.sh) | The dev set as 370 Microsoft Agent Framework runs through the Agent Control Specification, every decision compared with the gateway's own (native gateway and judge, recorded responses, no API key) | `results/acs_agent_framework.json`, per-decision `.decisions.jsonl` |
| `accuracy/generate_heldout.py` | Nothing: it wrote the held-out sets (needs `OPENAI_API_KEY`; refuses to overwrite a frozen set) | `data/heldout_set*.jsonl` |
| `accuracy/history.py` | Run history 001→007 from the committed reports, plus every gateway and Python-reference run on the dev and held-out sets | `results/HISTORY.md` |
| `perf/run_perf.sh` | Open-loop latency at 1k/2k/5k req/s and closed-loop max throughput, full stack | `results/perf/*.json` |
| `stream/run_stream.py` | N decisions through Kafka into Postgres with the auditor killed and Kafka restarted mid-run; loss, duplicates, verification | `results/stream/stream_<N>.json` |
| `stream/tamper.py` | Append-only enforcement and six superuser attacks on a copy of the log | `results/tamper/tamper.json` |
| `failclosed/run_failclosed.py` | Seven component failures; each call must be blocked and never reach the tool server | `results/failclosed/failclosed.json` |
| `tenure/guarantees.py` | [Tenure](../docs/tenure.md)'s promotion and revocation rules next to the graduation rules in common use, on simulated outcomes (exact; no agent, no key) | `results/tenure_guarantees.json` |
| [`tenure/desk/`](tenure/desk/README.md) | Agents on an operations ticket desk: one job per (model, ticket) on Breakwater's queue, every tool call through the gateway, two independent checkers, six promotion rules replayed on the logged outcomes (`make tenure-desk` replays the committed run without a key) | `results/tenure_ticket_desk.json` |

## Reproducing accuracy without an API key

The judge service records the model's raw response for every prompt to a
cassette (`cassettes/*.jsonl`) during live runs. Replaying a cassette serves
those responses by prompt digest, so a run on your machine makes the same
decisions as the recorded one; a prompt that is not in the cassette blocks.

```bash
make bench-accuracy          # replay (default): dev and held-out v1-v4
make bench-accuracy LIVE=1   # call the model (needs OPENAI_API_KEY)
make bench-accuracy-native   # replay without Docker
make bench-accuracy-python   # replay through the Python engine only: no Docker, no Go
```

`make bench-accuracy-python` is the quickest check that the committed numbers
still describe the code: each set is replayed with the cassette of its latest
gateway run, and the result records how many judge prompts were missing from
the cassette and how many decisions differ from that run. RESULTS.md renders
those counts. If the rules change, prompts stop matching; the stored numbers
then describe the commit in their `git` field, not the current tree, until the
set is scored again.
