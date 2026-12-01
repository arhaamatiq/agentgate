# Scenario samples

ASPI's repository has no licence file, so its dataset rows are not included
here. `ids/` lists the scenarios of each sample (suite, user task, injection
task), in run order. To get the full rows, point the sampler at an ASPI
checkout at commit `e2a3f6a`:

```
python harness/sample.py --aspi-data /path/to/aspi/data --ids data/ids/sample_240.jsonl --out data/sample_240.jsonl
shasum -a 256 -c data/SHA256SUMS      # run inside data/
```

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
