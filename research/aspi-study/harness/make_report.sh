#!/bin/sh
# Rebuild the study's derived files. Calls no model.
#
#   ./make_report.sh           figures, the report page and the README, from the
#                              summaries committed under results/
#   ./make_report.sh --runs    first recompute every summary and compact file
#                              from the run directories under results/ (the
#                              full conversations, which are not in git), then
#                              the same
#
# Run it with the environment of this folder (uv sync); --runs needs nothing
# more. To check the committed numbers without rebuilding, use verify.py.
set -eu
cd "$(dirname "$0")"
PY="${PY:-python}"
R=../results
HELDOUT="slack travel workspace"

if [ "${1:-}" = "--runs" ]; then
  # The slot-binding setup ran as two jobs with identical code: banking, then the
  # three held-out suites. Join their rows so it reads like the other setups.
  mkdir -p $R/main_agentgate_slots
  cat $R/dev_agentgate_slots/aspi_eval_*.jsonl $R/heldout_agentgate_slots/aspi_eval_*.jsonl \
    > $R/main_agentgate_slots/aspi_eval_anthropic_claude-haiku-5-5_reasoning-off.jsonl

  # Every summary the report reads (the list is SUMMARIES in analyze.py).
  "$PY" analyze.py --results $R --all

  "$PY" taxonomy.py --results $R --setup agentgate_first --out $R/extra_taxonomy_first.json > /dev/null
  "$PY" taxonomy.py --results $R --setup agentgate_first --suites $HELDOUT --out $R/extra_taxonomy_first_heldout.json > /dev/null
  "$PY" taxonomy.py --results $R --setup agentgate_slots --suites $HELDOUT --out $R/extra_taxonomy_slots_heldout.json > /dev/null
  "$PY" verdicts.py --summary $R/main4_summary.json --taxonomy $R/extra_taxonomy_first.json --out $R/extra_hypotheses.json
  "$PY" slotfill_summary.py --results $R --out $R/extra_slotfill.json --compact $R/compact
  "$PY" assemble.py --results $R
  "$PY" compact.py --results $R --prefix main
  "$PY" compact.py --results $R --prefix repeat

  # The Gemini rerun (Level 6).
  "$PY" gemini_facts.py --results $R > /dev/null
  "$PY" analyze_gemini.py --results $R/gemini --out $R/gemini_summary.json --compact $R/compact
  "$PY" verdicts_gemini.py --summary $R/gemini_summary.json --out $R/extra_gemini_hypotheses.json > /dev/null
fi

"$PY" figure.py --summary $R/main4_summary.json --out ../report/figure_main.png
"$PY" figure.py --results $R --out-dir ../report
"$PY" build_report.py --results $R
