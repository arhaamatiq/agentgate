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
