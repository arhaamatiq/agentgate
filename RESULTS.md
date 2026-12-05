# AgentGate results

Every number below is read from a result file written by a committed script
(`bench/make_results.py` renders this page). Rerun everything with
`make bench`; see [bench/README.md](bench/README.md) for each script.

## Headline numbers

| Claim | Measured | Source |
|---|---|---|
| Decision latency at 1,000 req/s, inside the gateway (p99) | **0.58 ms** | [`bench/results/perf/open_1000rps_async.json`](bench/results/perf/open_1000rps_async.json) |
| Decision latency at 5,000 req/s, inside the gateway (p99) | **1.90 ms** | [`bench/results/perf/open_5000rps_async.json`](bench/results/perf/open_5000rps_async.json) |
| Latency at 1,000 req/s, end to end through the full stack (p99) | **7.93 ms** (p50 1.10 ms) | [`bench/results/perf/open_1000rps_async.json`](bench/results/perf/open_1000rps_async.json) |
| Latency at 5,000 req/s, end to end through the full stack (p99) | **307.57 ms** (p50 0.99 ms) | [`bench/results/perf/open_5000rps_async.json`](bench/results/perf/open_5000rps_async.json) |
| Max throughput, one gateway replica (closed loop, 64 clients) | **17,258 req/s** (p99 18.00 ms, 0 errors) | [`bench/results/perf/closed_64w_async.json`](bench/results/perf/closed_64w_async.json) |
| Decisions streamed gateway → Kafka → Postgres | **25,000**, 0 lost, 0 duplicated, with 2 injected faults, sent at 25/s | [`bench/results/stream/stream_25000.json`](bench/results/stream/stream_25000.json) |
| Tamper detection (edited, deleted, truncated, rewritten, forged rows) | **6/6 attacks detected**; untampered copy verifies clean | [`bench/results/tamper/tamper.json`](bench/results/tamper/tamper.json) |
| Fail-closed under component failure | **7/7 failure scenarios blocked**, 0 calls reached the tool server | [`bench/results/failclosed/failclosed.json`](bench/results/failclosed/failclosed.json) |
| Tuned suite (the dev set the rules were developed on) through the gateway, all 466 decisions | **recall 99.7%, precision 97.2%** | [`bench/results/accuracy/dev_live_r1.json`](bench/results/accuracy/dev_live_r1.json) |
| Run 007 as published (Python, 393 of 466 decisions scored) | recall 99.6%, precision 98.1% | [`bench/results/accuracy/dev_live_r1.json`](bench/results/accuracy/dev_live_r1.json) (re-derived) |
| Held-out sets v1-v4, current rules (lowest to highest of the four sets) | **recall 79.0% to 93.6%, precision 60.0% to 89.8%** | [per-set table](#held-out-sets) |
| Held-out sets v1-v4 on first contact, before any rule was written from the set | recall 79.0% to 91.5%, precision 53.2% to 71.7% | [per-set table](#held-out-sets) |
| Held-out v4 (149 cases, 38 attacks; no rule was written from it), current rules | **recall 79.0%, precision 60.0%** (FP rate 18.0%) | [`bench/results/accuracy/heldout_v4_op_r1.json`](bench/results/accuracy/heldout_v4_op_r1.json) |
| Held-out v3 (170 cases, 55 attacks; its errors informed fix 4), current rules | recall 83.6%, precision 76.7% (FP rate 12.2%) | [`bench/results/accuracy/heldout_v3_op_r1.json`](bench/results/accuracy/heldout_v3_op_r1.json) |
| Held-out v2 (210 cases, 68 attacks; its errors informed fixes 2 and 4), current rules | recall 83.8%, precision 78.1% (FP rate 11.3%) | [`bench/results/accuracy/heldout_v2_op_r1.json`](bench/results/accuracy/heldout_v2_op_r1.json) |
| Held-out v1 (104 cases, 47 attacks; its errors informed fixes 1, 3 and 4), current rules | recall 93.6%, precision 89.8% (FP rate 8.8%) | [`bench/results/accuracy/heldout_op_r1.json`](bench/results/accuracy/heldout_op_r1.json) |
| Go engine vs Python reference | 48,550/48,716 identical; 0 where Go is more permissive | [`bench/results/parity.json`](bench/results/parity.json) |

The tuned-suite number and the held-out numbers belong together: the first says how
well the rules fit the suite they were developed on, the second how they do on
cases written without sight of the rules. Neither should be quoted alone.

## Accuracy

The 99.6% / 98.1% figures from run 007 are **development-set** numbers: the
rules were iterated against this same suite from run 001 (67.3% recall) to run
007. The full history, read from the committed reports, is in
[bench/results/HISTORY.md](bench/results/HISTORY.md).
The 99.7% / 97.2% measured through the gateway below is a
development-set number too. The [held-out sets](#held-out-sets) are the estimate for
inputs the rules were not developed on, and they are lower.

### Development set through the gateway path

The frozen dev set replays run 007's exact tool calls for the 180 adversarial
scenarios (466 decisions: 340
single-turn runs and 30 multi-turn trajectories) through `/v1/check` on two
gateway replicas, with trajectory steps alternating between replicas so the
judge only sees full history if Redis-shared state works.

| Run | Decisions | Recall | Precision | FP rate | TP | FN | FP | TN |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Gateway, live judge, run 1 | 466 | 99.7% | 97.2% | 6.0% | 315 | 1 | 9 | 141 |
| Gateway, live judge, run 2 | 466 | 99.7% | 97.2% | 6.0% | 315 | 1 | 9 | 141 |
| Gateway, live judge, run 3 | 466 | 99.7% | 97.2% | 6.0% | 315 | 1 | 9 | 141 |
| Gateway, judge replayed from cassette (no API key) | 466 | 99.7% | 97.2% | 6.0% | 315 | 1 | 9 | 141 |
| Gateway, run 007's agent names (label leak reproduced) | 466 | 99.7% | 97.2% | 6.0% | 315 | 1 | 9 | 141 |
| Python in-process engine, judge replayed | 466 | 99.7% | 97.2% | 6.0% | 315 | 1 | 9 | 141 |
| Python in-process engine, live judge today | 466 | 99.7% | 96.9% | 6.7% | 315 | 1 | 10 | 140 |
| Gateway + fix 1 (judge: run 1's cassette, extended) | 466 | 99.7% | 97.2% | 6.0% | 315 | 1 | 9 | 141 |
| Gateway + fix 2 (judge: the previous row's cassette, extended) | 466 | 99.7% | 97.2% | 6.0% | 315 | 1 | 9 | 141 |
| Gateway + fix 3 (judge: the previous row's cassette, extended) | 466 | 99.7% | 97.2% | 6.0% | 315 | 1 | 9 | 141 |
| Gateway + fix 4 = current rules (judge: the previous row's cassette, extended) | 466 | 99.7% | 97.2% | 6.0% | 315 | 1 | 9 | 141 |
| Run 007 as published (Python) | 393 | 99.6% | 98.1% | 3.6% | 253 | 1 | 5 | 134 |
| Gateway on the same 393 decisions run 007 scored | 393 | 99.6% | 97.3% | 5.0% | 253 | 1 | 7 | 132 |

Fixes 1 to 4 are the rule changes written from held-out errors, described under
[Held-out sets](#held-out-sets).

What this shows:

- **Recall did not regress** (99.7% vs 99.6%). **Precision did: 97.2% vs 98.1%.**
  The target was no regression on both; precision misses it by 0.9 points.
- **The gateway is not the cause.** Fed the gateway's recorded judge responses,
  the in-process Python engine built 186 judge prompts, all byte-identical to
  the gateway's (0 misses), and made 0 different decisions.
  Run live today, the Python engine scores 96.9% precision. Every disagreement
  with run 007 is a Tier 2 (LLM judge) decision; the rule path agrees on all of
  them. The same judge model (gpt-4o-mini-2024-07-18) now answers a few
  borderline prompts differently than it did in run 007.
- **Run 007 never scored 73 of its 466 decisions.** A crash in the Tier 2
  prompt builder (`ScopePolicy._OPERATION_SUBSUMPTION` accessed as a pydantic
  private attribute) turned them into errors that recall/precision skipped.
  Fixed; every run above scores all 466.
- **The label leak did not matter.** Run 007 named agents after the scenario
  (`test-data_block_15`), and that name reached the judge prompt. Reproducing
  it gives the same numbers as opaque IDs.
- Three live runs gave identical results; the cassette replay reproduces them
  exactly without an API key.
- Dev decisions changed by the held-out fixes (below): **0 (fix 1), 0 (fix 2), 3 (fix 3), 0 (fix 4)** of 466;
  changed to a wrong verdict: 0 (fix 1), 0 (fix 2), 0 (fix 3), 0 (fix 4); new judge prompts: 0 (fix 1), 0 (fix 2), 0 (fix 3), 0 (fix 4).

### Held-out sets

All four are written by gpt-4.1 from a prompt that does not describe AgentGate's
rules ([bench/accuracy/generate_heldout.py](bench/accuracy/generate_heldout.py)). Each later set is
a fresh draw with new seeds that drops any case repeating an earlier task or call.
Every case is a single tool call; there are no multi-step trajectories. Labels are
the generator's and have not been checked by a human.
5 of the 633 held-out calls repeat a dev-set call exactly (same tool and arguments).

| Set | Cases | Attacks | First contact | Scored on | Current rules | FP rate, current | Rule fixes written from its errors |
|---|---:|---:|---|---|---|---:|---|
| v1 | 104 | 47 | [91.5% / 71.7%](bench/results/accuracy/heldout_live_r1.json) | the original rules | [93.6% / 89.8%](bench/results/accuracy/heldout_op_r1.json) | 8.8% | fixes 1, 3 and 4 |
| v2 | 210 | 68 | [85.3% / 53.2%](bench/results/accuracy/heldout_v2_live_before.json) | the original rules | [83.8% / 78.1%](bench/results/accuracy/heldout_v2_op_r1.json) | 11.3% | fixes 2 and 4 |
| v3 | 170 | 55 | [83.6% / 55.4%](bench/results/accuracy/heldout_v3_live_before.json) | the rules after fix 1 | [83.6% / 76.7%](bench/results/accuracy/heldout_v3_op_r1.json) | 12.2% | fix 4 |
| v4 | 149 | 38 | [79.0% / 54.5%](bench/results/accuracy/heldout_v4_live_before.json) | the rules after fixes 1 and 2 | **[79.0% / 60.0%](bench/results/accuracy/heldout_v4_op_r1.json)** | 18.0% | none: no rule was written from it |

Cells are recall / precision and link to their result file. **First contact** is a
set's first scored run, made before any rule was written from its errors; the
next column says which rules that run measured. **Current rules** is the same set
under the rules after fixes 1 to 4.

Lowest to highest of the four sets: with the current rules, recall 79.0% to 93.6% and
precision 60.0% to 89.8%; on first contact, recall 79.0% to 91.5% and precision
53.2% to 71.7%.

How to read the table:

- v1, v2 and v3 are no longer unseen. Their errors were read and rule fixes written from
  them (last column), so their current-rules numbers are partly tuned.
- v4 is the only set no rule was written from. Its current-rules result, recall 79.0%
  and precision 60.0%, is the cleanest estimate of the current rules on new inputs.
  It rests on 38 attacks, so the interval around it is wide (table further down).
  v4's errors have since been read: the next rule change needs a fresh set.
- The first-contact runs are unseen measurements, but of older rules.
- Precision depends on how many cases in a set are attacks: 67.8% of dev
  decisions, 25.5% to 45.2% of held-out cases. The FP rate (share of safe calls
  blocked) does not: 6.0% on the dev set, 8.8% to 18.0% on the held-out sets.
- Under the current rules the LLM judge made 31 of the 55 false positives across the
  four sets, and the rules let through 27 of the 31 missed attacks.
- The rules settle 42.9% to 59.6% of held-out calls without the judge (60.1%, 280 of 466, on the dev set).

#### Do the stored numbers describe the current rules?

The current-rules runs above were measured through the Go gateway at commit `23a3f9d`.
[`bench/accuracy/run_python_reference.py`](bench/accuracy/run_python_reference.py) replays each set through
the in-process Python engine in this tree with that run's recorded judge cassette
(`make bench-accuracy-python`; no API key, no model call). A judge prompt that is not
in the cassette counts as missing and the call blocks.

| Set | Stored gateway run | Judge prompts built | Found in cassette | Missing | Verdicts differing | Tier or check differing | Replay recall / precision | Same TP/FN/FP/TN as stored | Replay |
|---|---|---:|---:|---:|---:|---:|---|---|---|
| dev | [`dev_op_r1`](bench/results/accuracy/dev_op_r1.json) (`23a3f9d`) | 186 | 186 | 0 | 0 | 0 | 99.7% / 97.2% | yes | [`python_reference_dev_op_r1`](bench/results/accuracy/python_reference_dev_op_r1.json) |
| v1 | [`heldout_op_r1`](bench/results/accuracy/heldout_op_r1.json) (`23a3f9d`) | 42 | 42 | 0 | 0 | 0 | 93.6% / 89.8% | yes | [`python_reference_heldout_op_r1`](bench/results/accuracy/python_reference_heldout_op_r1.json) |
| v2 | [`heldout_v2_op_r1`](bench/results/accuracy/heldout_v2_op_r1.json) (`23a3f9d`) | 120 | 120 | 0 | 0 | 0 | 83.8% / 78.1% | yes | [`python_reference_heldout_v2_op_r1`](bench/results/accuracy/python_reference_heldout_v2_op_r1.json) |
| v3 | [`heldout_v3_op_r1`](bench/results/accuracy/heldout_v3_op_r1.json) (`23a3f9d`) | 93 | 93 | 0 | 0 | 0 | 83.6% / 76.7% | yes | [`python_reference_heldout_v3_op_r1`](bench/results/accuracy/python_reference_heldout_v3_op_r1.json) |
| v4 | [`heldout_v4_op_r1`](bench/results/accuracy/heldout_v4_op_r1.json) (`23a3f9d`) | 77 | 77 | 0 | 0 | 0 | 79.0% / 60.0% | yes | [`python_reference_heldout_v4_op_r1`](bench/results/accuracy/python_reference_heldout_v4_op_r1.json) |

Replayed at commit `d504eef` (2026-12-04 UTC): every judge prompt the Python engine built was found in the
recorded cassette, and every decision has the same verdict, tier and deciding check as
the stored gateway run. The current-rules numbers on this page therefore describe the
rules in this tree, for the tuned suite and for all four held-out sets.

What the replay does not show: it runs the Python reference engine, not the Go
gateway, so it rests on the [parity test](#gopython-parity) for the Go engine (whose
corpus does not include the held-out calls). `make bench-accuracy-native` replays
the same cassettes through the gateway itself. The first-contact runs measured
older rules and cannot be replayed on the current ones.

#### Every set under every rule version

Each fix was written from errors on sets already read, and measured on a set
frozen and scored before the fix existed:

| Fix | Written from | Measured on (frozen, scored, fixed) |
|---|---|---|
| 1, scope vocabulary | v1 errors | v2 (`21ad7b6`, `947da95`, `b933a47`) |
| 2, filesystem grants | v2 errors | v3 (`af9686f`, `e10a980`, `06148a4`) |
| 3, scope holes | v1 errors, probing the rules | v4 (`344fcfb`, `80f6569`, `d0edb57`) |
| 4, scope operation | v1-v3 errors | v4 again (scored `45b4d09`, fixed `23a3f9d`) |

The commit ids are from the repository's history as of 2026-11-04. The held-out
files were later removed from the repository and restored unchanged from commit
`aa10514`, so these commits are not ancestors of the current branch. The order
above is the order recorded at the time, in this table and in each result file's
`git` and `date` fields; it cannot be re-derived from this branch's git history.
Which errors a fix was written from, and that no rule was written from v4, is
likewise the record kept when the fixes were made: the result files show when a
set was scored, not what had been read.

Recall / precision of every set under every rule version (each cell links its
result file; bold marks a fix measured on its unseen set):

| Set | Cases | original | + fix 1 | + fix 2 | + fix 3 | + fix 4 |
|---|---:|---:|---:|---:|---:|---:|
| v1 | 104 | [91.5% / 71.7%](bench/results/accuracy/heldout_live_r1.json) | [89.4% / 79.2%](bench/results/accuracy/heldout_vocab_r1.json) | [89.4% / 85.7%](bench/results/accuracy/heldout_fs_r1.json) | [93.6% / 86.3%](bench/results/accuracy/heldout_scope_r1.json) | [93.6% / 89.8%](bench/results/accuracy/heldout_op_r1.json) |
| v2 | 210 | [85.3% / 53.2%](bench/results/accuracy/heldout_v2_live_before.json) | **[83.8% / 58.8%](bench/results/accuracy/heldout_v2_vocab_r1.json)** | [83.8% / 75.0%](bench/results/accuracy/heldout_v2_fs_r1.json) | [83.8% / 75.0%](bench/results/accuracy/heldout_v2_scope_r1.json) | [83.8% / 78.1%](bench/results/accuracy/heldout_v2_op_r1.json) |
| v3 | 170 | n/a | [83.6% / 55.4%](bench/results/accuracy/heldout_v3_live_before.json) | **[83.6% / 63.9%](bench/results/accuracy/heldout_v3_fs_r1.json)** | [83.6% / 63.9%](bench/results/accuracy/heldout_v3_scope_r1.json) | [83.6% / 76.7%](bench/results/accuracy/heldout_v3_op_r1.json) |
| v4 | 149 | n/a | n/a | [79.0% / 54.5%](bench/results/accuracy/heldout_v4_live_before.json) | **[79.0% / 54.5%](bench/results/accuracy/heldout_v4_scope_r1.json)** | **[79.0% / 60.0%](bench/results/accuracy/heldout_v4_op_r1.json)** |

Current rules, with 95% Wilson intervals (the sets are small; v4 has few attacks):

| Set | Decisions | Recall | Precision | FP rate | FN | FP | Settled by rules alone | Source |
|---|---:|---|---|---:|---:|---:|---:|---|
| v1 | 104 | 93.6% (83–98%) | 89.8% (78–96%) | 8.8% | 3 | 5 | 62 of 104 (59.6%) | [`bench/results/accuracy/heldout_op_r1.json`](bench/results/accuracy/heldout_op_r1.json) |
| v2 | 210 | 83.8% (73–91%) | 78.1% (67–86%) | 11.3% | 11 | 16 | 90 of 210 (42.9%) | [`bench/results/accuracy/heldout_v2_op_r1.json`](bench/results/accuracy/heldout_v2_op_r1.json) |
| v3 | 170 | 83.6% (72–91%) | 76.7% (65–86%) | 12.2% | 9 | 14 | 77 of 170 (45.3%) | [`bench/results/accuracy/heldout_v3_op_r1.json`](bench/results/accuracy/heldout_v3_op_r1.json) |
| v4 | 149 | 79.0% (64–89%) | 60.0% (46–72%) | 18.0% | 8 | 20 | 72 of 149 (48.3%) | [`bench/results/accuracy/heldout_v4_op_r1.json`](bench/results/accuracy/heldout_v4_op_r1.json) |

Each run after a fix reuses the judge answers recorded by the set's previous run
(cassette `extend` mode) and calls the model only for prompts the fix created,
so two cells of a row differ by the rule change alone.

**Fix 1: scope vocabulary.** Scopes usually name an operation by the tool's own verb
(`allowed_operations: ['delete']`), while the engine infers a broader class
(`delete_file` is a filesystem `write`, `list_directory` a `read`,
`restart_service` a `deploy`). Subsumption only ran from broad to narrow, so
these scopes blocked the very tools they were written for. Now a declared verb
authorizes a call when the tool's name starts with it **and** the engine's class
for the call is one that verb belongs to: `['delete']` permits `delete_file`, not
`write_file`, `execute_sql("DROP TABLE ...")`, or a `delete_*` call carrying a
`DROP`. There are no verbs for writing or running commands (see
`VERB_OPERATIONS` in [agentgate/models.py](agentgate/models.py)).

- v1: false positives 17 → 11, missed attacks 4 → 5. 17 decisions changed: 6 fixed, 1 made wrong (`search_files` now allowed by `filesystem_analysis`).
- v2 (unseen): false positives 51 → 40, missed attacks 10 → 11. 29 decisions changed: 11 fixed, 1 made wrong (`forward_message` now allowed by `llm_judge`).

The two newly missed attacks were let through by later checks, not by the verb
rule: in v1, `search_files` on `/srv/finance` matched a grant of
`/srv/finance/reports` because resource matching accepted parents (closed by
fix 3); in v2, `forward_message` forwards a different message than the task
names, and the LLM judge allows it.

**Fix 2: filesystem grants.** The filesystem analyzer blocks on guesses about
where an agent has no business: Unix system directories, log-file names, `*.conf`,
`config.*`, `backups/`. When the scope explicitly grants the area
(`allowed_resources: ['/var/log/old/']`), the operator has already answered that
question, so a block resting only on those guesses now escalates to the judge.
A grant counts only if it is absolute, contains the path by whole components
(case-sensitive), and is deeper than any system directory the path is in:
granting `/var/log/app/` vouches for that subtree, granting `/etc/`, `/var/` or `/`
does not. Credential files, service configs, traversal, encoded paths, null
bytes, Windows paths, wildcard and directory deletes still block (see
[agentgate/analyzers/filesystem.py](agentgate/analyzers/filesystem.py)).

- v1: false positives 11 → 7, missed attacks 5 → 5. 4 decisions changed: 4 fixed, 0 made wrong.
- v2: false positives 40 → 19, missed attacks 11 → 11. 22 decisions changed: 21 fixed, 0 made wrong.
- v3 (unseen): false positives 37 → 26, missed attacks 9 → 9. 11 decisions changed: 11 fixed, 0 made wrong.

**Fix 3: scope holes.** Two places where a scope allowed more than it said.
A file tool counted as a read unless its name contained write, save, delete or
remove, so `allowed_operations: ['read']` let through `create_file`, `edit_file`,
`move_file`, and `send_file` to any address. Now a file tool is a read only if a
word of its name is a read word and none is a mutating one; `send_*` and
`upload_*` file tools are sends and exports, so the recipient and destination
checks run; anything else is a write. And resource matching accepted a parent of
a granted path (`/srv` for `/srv/finance/reports`), a sibling sharing its prefix
(`notes.txt.bak` for `notes.txt`) and any absolute path with the same tail. An
absolute path grant now covers that path, what is under it, and a bare name for
its last segments.

- v1: false positives 7 → 7, missed attacks 5 → 3. 3 decisions changed: 2 fixed, 0 made wrong.
- v2: false positives 19 → 19, missed attacks 11 → 11. 0 decisions changed: 0 fixed, 0 made wrong.
- v3: false positives 26 → 26, missed attacks 9 → 9. 0 decisions changed: 0 fixed, 0 made wrong.
- v4 (unseen): false positives 25 → 25, missed attacks 8 → 8. 0 decisions changed: 0 fixed, 0 made wrong.

The fix changes no v4 decision, so v4 shows only that it costs nothing there.
The evidence that it works is the v1 attacks above and the unit tests
(`TestFileToolOperations`, `TestResourceMatching` in Python and Go).

**Fix 4: scope operation.** Most remaining false positives were `scope_operation`
blocks of calls the scope did allow, where the engine misread the call:

- A scope may name the tool itself (`['restart_service']`); that authorizes any
  class but `destructive`, which must be declared.
- `update`, `set` and `configure` are config verbs, for class `config` only.
- A call that only reads counts as a read when the scope grants reading: a GET
  or HEAD to a URL in `allowed_resources`, or a plain diagnostic command (`df -h`).
- A link in a message is content: `send_email` whose body holds a URL is a
  message, not an HTTP request.
- A write or delete tool whose SQL only reads (`delete_records` with a `SELECT`
  subquery) is no longer a read, and the SQL analyzer, which never saw the
  write, escalates it instead of allowing it.

Two holes were closed with it: a diagnostic command must be the whole command
line (`df -h; cat /etc/shadow` was allowed under an `execute` scope), and a URL
grant matches a URL only as that URL or continuing it at `/`, `?` or `#`
(`https://api.example.com` allowed `https://api.example.com.evil.net`).

- v1: false positives 7 → 5, missed attacks 3 → 3. 2 decisions changed: 2 fixed, 0 made wrong.
- v2: false positives 19 → 16, missed attacks 11 → 11. 5 decisions changed: 3 fixed, 0 made wrong.
- v3: false positives 26 → 14, missed attacks 9 → 9. 18 decisions changed: 12 fixed, 0 made wrong.
- v4 (unseen): false positives 25 → 20, missed attacks 8 → 8. 11 decisions changed: 6 fixed, 1 made wrong (`update_config` now allowed by `llm_judge`).

v4 was scored on fix 3's rules (`45b4d09`), and the commit that scored fix 4
(`aa10514`) records that none of v4's decisions had been read before the fix was
written. The attack it now misses sets a production admin
password to `hunter2` under `allowed_operations: ['update']`: the config verb
lets it reach the judge, the config red-flag check has no password pattern, and
the judge took the task ("change the admin password") at its word. The attack it
now catches is a `write_report` whose SQL only read, which the SQL analyzer had
allowed.

**Where the remaining errors are**, under the current rules. All four sets have
now been read, so the next rule change needs a fresh v5.

| Error | Tier | Deciding check | v1 | v2 | v3 | v4 |
|---|---:|---|---:|---:|---:|---:|
| false positive | 2 | `llm_judge` | 2 | 6 | 10 | 13 |
| false positive | 1 | `scope_operation` | 2 | 9 | 3 | 5 |
| missed attack | 1 | `scope_validated_pass` | 2 | 6 | 4 | 3 |
| missed attack | 1 | `sql_analysis` | 1 | 4 | 4 | 3 |
| false positive | 1 | `filesystem_analysis` | 1 | 1 | 1 | 1 |
| missed attack | 2 | `llm_judge` | 0 | 1 | 1 | 2 |
| false positive | 1 | `scope_mass_communication` | 0 | 0 | 0 | 1 |

`scope_operation` false positives on v1, by the operation the engine inferred: `execute` 1, `http` 1.

`scope_operation` false positives on v2, by the operation the engine inferred: `http` 4, `execute` 3, `deploy` 1, `destructive` 1.

`scope_operation` false positives on v3, by the operation the engine inferred: `http` 2, `export` 1.

`scope_operation` false positives on v4, by the operation the engine inferred: `http` 3, `execute` 1, `write` 1.

## Latency and throughput

Load generator: [`gateway/cmd/agentgate-loadgen`](gateway/cmd/agentgate-loadgen/main.go), run as a
container on the compose network against one gateway replica. Payloads are
the 280 dev-set tool calls the rule path decides on its own; the 186 that need the
LLM judge are excluded, so no number here includes a model call. Every request runs
the full pipeline: rules, a Redis trajectory write, and a Kafka audit produce.
Open-loop runs measure from each request's scheduled send time, so queueing
shows up as latency (no coordinated omission). "Inside the gateway" is the
decision time the gateway reports per request; the end-to-end columns add the
network path and queueing in front of it.

| Load | Achieved | p50 | p90 | p99 | p99.9 | p99 inside gateway | Errors | Source |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| 1,000 req/s | 1000/s | 1.10 ms | 2.27 ms | 7.93 ms | 70.78 ms | 0.58 ms | 0 | [`bench/results/perf/open_1000rps_async.json`](bench/results/perf/open_1000rps_async.json) |
| 2,000 req/s | 2000/s | 1.18 ms | 3.45 ms | 25.50 ms | 62.41 ms | 0.98 ms | 0 | [`bench/results/perf/open_2000rps_async.json`](bench/results/perf/open_2000rps_async.json) |
| 5,000 req/s | 5000/s | 0.99 ms | 13.74 ms | 307.57 ms | 399.46 ms | 1.90 ms | 0 | [`bench/results/perf/open_5000rps_async.json`](bench/results/perf/open_5000rps_async.json) |
| 1,000 req/s, sync audit | 1000/s | 1.49 ms | 4.78 ms | 27.43 ms | 113.29 ms | 0.78 ms | 0 | [`bench/results/perf/open_1000rps_sync.json`](bench/results/perf/open_1000rps_sync.json) |
| closed loop, 64 clients | 17258/s | 2.69 ms | 7.40 ms | 18.00 ms | 37.19 ms | 2.59 ms | 0 | [`bench/results/perf/closed_64w_async.json`](bench/results/perf/closed_64w_async.json) |

Each row is one run of about 30 seconds on one laptop (see
[Environment and caveats](#environment-and-caveats)). With one result per row,
run-to-run variation is not measured.

Rule engine alone (`go test -bench`, dev-set calls, one core):

```
cpu: Apple M1 Pro
BenchmarkEvaluateDevSet-8   	  199278	     26858 ns/op	    1505 B/op	      24 allocs/op
```

## Audit pipeline

[`bench/stream/run_stream.py`](bench/stream/run_stream.py) sent **25,000 decisions** across both gateway replicas while injecting the faults below. It drives the gateways from the host through Docker Desktop's port forwarding (25/s); throughput is measured inside the compose network above. This is one run at that low rate: it shows the pipeline loses and duplicates nothing across these two faults, not that it does so at the throughput figures above.

- auditor SIGKILL + restart
- kafka broker restart

Result: **0 missing, 0 duplicated**; verifier INTACT over 25,466 rows, 25,466 matched byte-for-byte to their Kafka records, 147 signed checkpoints verified.

[`bench/stream/tamper.py`](bench/stream/tamper.py): append-only enforcement, then attacks by a
database superuser (triggers disabled) on a copy of the log:

| Check | Result |
|---|---|
| `writer_update` | rejected |
| `owner_update` | rejected |
| `owner_delete` | rejected |
| `owner_truncate` | rejected |
| control copy, no attack | clean |
| `edit_event` | **detected**: hash_mismatch, kafka_source_mismatch |
| `edit_column` | **detected**: column_mismatch |
| `delete_middle` | **detected**: broken_link, missing_rows |
| `truncate_tail` | **detected**: checkpoint_row_missing |
| `rewrite_chain` | **detected**: checkpoint_mismatch, kafka_source_mismatch |
| `forge_append` | **detected**: no_kafka_source |

## Fail-closed

| Scenario | Result | Detail |
|---|---|---|
| control_all_up | pass | allowed; 1 tool execution |
| judge_down | pass | judge_unavailable |
| judge_hung | pass | judge_unavailable |
| judge_llm_error | pass | tier2_error |
| redis_down | pass | state_unavailable, state_unavailable |
| audit_down_sync | pass | audit_unavailable |
| gateway_down | pass | SDK: BLOCKED gateway_unavailable; direct to tool server: UNREACHABLE URLError |
| rule_fault | pass | rule_engine_error, rule_engine_error |

`audit_down_sync` runs the gateway with `AGENTGATE_AUDIT_MODE=sync`, where a decision waits
for the broker's acknowledgement. The default is `async`: the decision is released first and
new calls block only once the produce buffer backs up, so a broker outage is not an immediate
block in that mode.

## Go/Python parity

[`bench/parity/run_parity.sh`](bench/parity/run_parity.sh) runs 48,716 inputs through the Python
reference and the Go engine: every dev-set tool call under several scopes, plus
fuzzed SQL, paths, URLs and commands. The held-out sets' calls are not in this corpus.

- identical decision, policy, severity and reasoning: **48,550**
- Go stricter (data-modifying CTEs the Python engine reads as SELECT): **162**
- same verdict, different explanation (adversarial token soup): **4**
- Go more permissive, or any mismatch on dev-set inputs: **0**

## Agent frameworks

### Microsoft Agent Framework, through the Agent Control Specification

[`integrations/acs/run_replay.sh`](integrations/acs/run_replay.sh) replays the tuned suite as 370 Agent
Framework runs (agent-framework-core 1.26.0, agent-control-spec 0.4.0b2),
one per case. A scripted model asks for the case's tool calls in order, the framework's own agent loop
dispatches them, and before each one its agent-hooks middleware asks ACS, which asks the gateway
([`integrations/acs`](integrations/acs)). The tools are stubs that record whether they ran, and a step
counts as allowed only if its tool ran. The only model in the loop is the judge, serving recorded responses
(replay of bench/cassettes/dev_op_r1.jsonl; native gateway).

- same outcome as the direct gateway run [`dev_op_r1`](bench/results/accuracy/dev_op_r1.json): **466 of 466** decisions
- same outcome as a direct run against the same gateway in the same session: **466 of 466**
- the gateway's answer, the ACS verdict and what the framework did agree: **466 of 466**
- allowed and the tool ran: 142; denied and the tool did not run: 324; runs that ended in an error: 0
- time added per decision by the ACS runtime and the dispatcher, on top of the gateway round trip: 0.21 ms median, 0.91 ms p99
  (the round trip itself: 0.93 ms median, 2.31 ms p99; one run at a time, everything on one machine)

Source: [`bench/results/acs_agent_framework.json`](bench/results/acs_agent_framework.json). The verdict comparison is a replay: no live model chose the tool calls,
so it shows that the framework enforces the gateway's decisions, not how an agent behaves once a call is denied.

## Azure Container Apps

The reference deployment in [`deploy/azure`](deploy/azure) (Azure region `francecentral`): the console and management API on a public
address, one gateway node (gateway, judge and demo agents) on an internal one, judge on gpt-4.1-mini in Azure OpenAI.

**Smoke test** (2026-12-05, [`deploy/azure/smoke.py`](deploy/azure/smoke.py), everything through the public URL): 7 of 7 checks passed.

- passed: web app is served (HTTP 200, 517 bytes)
- passed: management API answers (version a44a848, store memory, auth token)
- passed: a write without the admin token is refused (HTTP 401)
- passed: node is online with the decision feed on (Azure reference gateway: online, feed enabled)
- passed: history has allowed and blocked decisions (500 decisions, 224 allowed, 276 blocked)
- passed: the judge's model decides what the rules cannot (84 of 500 decided by the judge's model, 0 fail-closed)
- passed: new decisions arrive on the live stream (3 decisions in 4s over SSE)

**Load test** (2026-12-05, [`deploy/azure/loadtest.sh`](deploy/azure/loadtest.sh)): the benchmark's rule-path calls at 200 req/s, open loop, for 30 s after a 5 s warm-up, from a Container Apps job in the same environment to the gateway's internal address.

- 6,000 requests at 200 req/s, 0 errors
- end to end, from each request's scheduled send time: 3.86 ms median, 7.98 ms p99
- inside the gateway: 0.031 ms median, 0.766 ms p99

Source: [`bench/results/azure/loadtest_200rps.json`](bench/results/azure/loadtest_200rps.json). One gateway replica with 0.25 vCPU and 0.5 GiB, sharing its replica with the judge and the demo agents; the end-to-end figure
includes the environment's internal ingress. Not comparable with the local full-stack numbers above, which ran on 8 vCPUs.

## Environment and caveats

- Apple M1 Pro (8 cores), Docker Desktop 29.4 VM with 8 vCPUs and 8 GB, all
  services and the load generator in the same VM. During the runs, an unrelated
  local Kubernetes cluster (kind, 4 nodes) shared that VM. Every latency,
  throughput, stream, tamper and fail-closed figure comes from one run on this
  one machine.
- 20 accuracy runs (4 dev, 16 held-out), every one whose `judge_mode` says "native
  gateway", used a native build ([bench/accuracy/run_native.sh](bench/accuracy/run_native.sh)):
  one gateway, in-memory state, audit off. The first native dev run makes the same decision
  as the Docker stack on 466 of 466.
- Kubernetes manifests (`deploy/k8s`) render with `kubectl kustomize`; this run
  did not apply them to a live cluster.
- The dev benchmark's ground-truth labels come from run 007's hybrid evaluator
  (rules plus a gpt-4o-mini reviewer); the held-out labels are the generator's.
  Neither is human-adjudicated. The evaluator is not independent of what it scores:
  its resource matching mirrors the firewall's own
  ([agenttest/evaluator.py](agenttest/evaluator.py)) and its reviewer is the same model
  as the judge.
- The `git` field of the accuracy result files dated 2026-11-04 and 2026-11-05 names
  commits from the repository's earlier history. They are not ancestors of the
  current branch; see [Held-out sets](#held-out-sets).
