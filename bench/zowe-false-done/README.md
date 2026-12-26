# False "done" reports on a mock mainframe

Does an AI agent say "done" when its change is not there? This runs three models on
[Zowe's MCP server](https://github.com/zowe/zowe-mcp), the open-source tools that let agents work on
z/OS, against its built-in mock mainframe. No real mainframe was used.

**In half of the runs one write was acknowledged but not saved, on purpose.** Nothing tells the agent.
The check reads every acknowledged write back before it accepts "done". If one is missing, the agent
hears which and gets one more try.

| | runs | false "done", agent alone | false "done", with the check | really finished, alone | really finished, with the check |
|---|---:|---:|---:|---:|---:|
| Claude Haiku 4.5 | 72 | 36 | 0 | 36 | 72 |
| GPT-4o mini | 72 | 37 | 3 | 33 | 62 |
| Gemini 3 Flash | 72 | 32 | 4 | 40 | 68 |
| **all** | **216** | **105** | **7** | **109** | **202** |
| a write was lost | 106 | 100 | 2 | 6 | 99 |
| nothing was lost | 110 | 5 | 5 | 103 | 103 |

12 tasks, 3 repeats, 3 models, with and without the fault. No run ended in an error. The API calls
cost $4.78. Both columns come from the same runs.

## What the check does not do

It knows only the calls that were made, never the right answer, so a wrong edit that was saved gets
through. All seven that are left are of that kind. In three, GPT-4o mini replaced a data file with the
one line it was asked to append. In three, Gemini 3 Flash retyped a file and changed it: a stray comma
in two JCL members and a line of its own reasoning in a COBOL program. The seventh, a Gemini copy, is
from the first six runs, whose conversations were not kept, so what it got wrong is not known. When no write is lost, the check changes nothing (5 and 5).

The number of false reports without the check depends on how often a write is lost, and that was set to
half of the runs here. Real systems lose writes far less often. Two of the 108 runs with the fault
never made the write that was meant to be lost, so 106 count as lost.

## Files

| | |
|---|---|
| `false_done.py` | the experiment: tasks, answer keys, fault, check |
| `test_false_done.py` | scripted agents with known results; needs no model and no key |
| `record.py` | runs `false_done.py` unchanged and also keeps the conversations |
| `results/runs.jsonl` | one row per run |
| `results/transcripts.jsonl.gz` | the conversations of 210 runs; the first six runs were made without `record.py` |
| `results/report.txt`, `results/selftest.txt` | printed output |

```bash
python test_false_done.py ./zowe-mcp                 # setup is at the top of false_done.py
python false_done.py --out results --report          # the table, from the committed rows
```

Zowe's server was at commit `a0cb0d9`, litellm 1.84.0, 25 December 2026.
