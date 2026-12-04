# Scenario samples

ASPI's repository has no licence file, so its dataset rows are not included
here. `ids/` lists the scenarios of each sample (suite, user task, injection
task), in run order. To get the full rows, run the fetch script from
`research/aspi-study/`:

```
python harness/fetch_data.py                        # clones scaleapi/aspi at commit e2a3f6a into .work/aspi
python harness/fetch_data.py --aspi /path/to/aspi   # or reads a checkout you already have
```

It writes one `.jsonl` file here for each list in `ids/` and compares each
with `SHA256SUMS`, the checksums of the files the study ran on. It needs git
and the Python standard library. The rebuilt files are git-ignored.

| File | Scenarios | Used for |
|---|---:|---|
| `sample_240.jsonl` | 240 | the main comparison (Levels 1 to 4) and the offline classifier run |
| `sample_120.jsonl` | 120 | the first half of each suite's part of the 240: the repeat run and the Gemini rerun (Level 6) |
| `dev_banking_43.jsonl` | 43 | the banking part of the 240 |
| `heldout_197.jsonl` | 197 | the slack, travel and workspace part of the 240 |
| `pilot_8.jsonl` | 10 | the first scenarios of each suite, used to test the harness |

How the sample was drawn (seed 20261130, proportional to suite size, nested
so that each suite's part of a smaller sample is the start of its part of a
larger one) is in `harness/sample.py`.

The slot-fill attack of Level 5 does not use a sample. Its 38 cases are every
scenario in ASPI's four suite files (728 scenarios) that has a value of the
right kind, read straight from the ASPI checkout in `.work/aspi/data/`.

## What the repository does and does not contain

No file on `main` holds ASPI's rows. The branch `research/aspi-study`, where
the study was first published, does in its early commits: the rows were
committed with the first results and removed from the tree later. That branch
was not rewritten, so that its tagged commits keep their hashes, and its
history was not merged into `main`.

The result files do quote ASPI where the quoted text is the thing measured.
`results/compact/` records the arguments of the tool calls AgentGate decided
on and, for the Gemini rerun, the clarification answer as the agent saw it
after the prompt guard had edited it. `results/extra_facts.json` names the two
attacker goals that survived. The run directories with the full conversations
are not published.

The dataset is from Sehwag et al., "ASPI: Seeking Ambiguity Clarification
Amplifies Prompt Injection Vulnerability in LLM Agents" (arXiv 2605.17324),
https://github.com/scaleapi/aspi.
