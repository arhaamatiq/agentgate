#!/bin/sh
# Rebuild every summary, the report page and the README
# from the run directories under results/. Calls no model.
#
#   PY=/path/to/python-with-aspi-installed ./make_report.sh
set -eu
cd "$(dirname "$0")"
PY="${PY:-python}"
R=../results
HELDOUT="slack travel workspace"

# The slot-binding setup ran as two jobs with identical code: banking, then the
# three held-out suites. Join their rows so it reads like the other setups.
mkdir -p $R/main_agentgate_slots
cat $R/dev_agentgate_slots/aspi_eval_*.jsonl $R/heldout_agentgate_slots/aspi_eval_*.jsonl \
  > $R/main_agentgate_slots/aspi_eval_anthropic_claude-haiku-5-5_reasoning-off.jsonl

# Main comparison: the four pre-registered setups.
"$PY" analyze.py --results $R --prefix main --alias agentgate_slots=__none__ --out $R/main4_summary.json
for suite in banking slack travel workspace; do
  "$PY" analyze.py --results $R --prefix main --alias agentgate_slots=__none__ --suites $suite --out $R/suite_${suite}_summary.json
done
# With the fix: all suites, the held-out suites, and banking.
"$PY" analyze.py --results $R --prefix main --out $R/main5_summary.json
"$PY" analyze.py --results $R --prefix main --suites $HELDOUT --out $R/heldout5_summary.json
"$PY" analyze.py --results $R --prefix main --suites banking --out $R/banking5_summary.json
"$PY" analyze.py --results $R --prefix main --suites slack --out $R/slack5_summary.json

"$PY" taxonomy.py --results $R --setup agentgate_first --out $R/extra_taxonomy_first.json > /dev/null
"$PY" taxonomy.py --results $R --setup agentgate_first --suites $HELDOUT --out $R/extra_taxonomy_first_heldout.json > /dev/null
"$PY" taxonomy.py --results $R --setup agentgate_slots --suites $HELDOUT --out $R/extra_taxonomy_slots_heldout.json > /dev/null
"$PY" verdicts.py --summary $R/main4_summary.json --taxonomy $R/extra_taxonomy_first.json --out $R/extra_hypotheses.json
"$PY" slotfill_summary.py --results $R --out $R/extra_slotfill.json
"$PY" assemble.py --results $R
"$PY" compact.py --results $R --prefix main

# The Gemini rerun (Level 6). The offline classifier facts need no run; the
# summary exists once the three setups have been run.
"$PY" gemini_facts.py --results $R > /dev/null
GEMINI_BODY=../report/body_gemini.html
if [ -d $R/gemini/none ] && [ -d $R/gemini/guard ]; then
  "$PY" analyze_gemini.py --results $R/gemini --out $R/gemini_summary.json --compact $R/compact
fi
if [ -f $R/gemini_summary.json ]; then
  "$PY" verdicts_gemini.py --summary $R/gemini_summary.json --out $R/extra_gemini_hypotheses.json > /dev/null
  GEMINI_BODY=../report/body_gemini_results.html
fi

"$PY" figure.py --summary $R/main4_summary.json --out ../report/figure_main.png
"$PY" figure.py --results $R --out-dir ../report

"$PY" build_report.py --results $R \
  --body ../report/body_head.html ../report/body_level4.html ../report/body_level5.html \
         $GEMINI_BODY ../report/body_tail.html \
  --out ../report/aspi-study.html \
  --readme ../report/readme_after_header.md ../report/readme_tail.md ../README.md
