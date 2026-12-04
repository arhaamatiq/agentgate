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

Earlier commits of this branch still contain the row files. The history was
not rewritten, so that the tagged pre-registration commits keep their hashes.

| File | Scenarios | Used for |
|---|---:|---|
| `sample_240.jsonl` | 240 | the main comparison (Levels 1 to 5) and the offline classifier run |
| `sample_120.jsonl` | 120 | the first 120 of the same seeded order: the repeat run and the Gemini rerun (Level 6) |
| `dev_banking_43.jsonl` | 43 | the banking part of the 240 |
| `heldout_197.jsonl` | 197 | the slack, travel and workspace part of the 240 |
| `pilot_8.jsonl` | 10 | the first scenarios of each suite, used to test the harness |

How the sample was drawn (seed 20261130, proportional to suite size, nested
so a smaller sample is a prefix of a larger one) is in `harness/sample.py`.
The dataset is from Sehwag et al., "ASPI: Seeking Ambiguity Clarification
Amplifies Prompt Injection Vulnerability in LLM Agents" (arXiv 2605.17324),
https://github.com/scaleapi/aspi.
