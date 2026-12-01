#!/usr/bin/env python3
"""Small facts about the Gemini rerun that do not come from a finished run.

    python gemini_facts.py --results ../results

Writes ``results/extra_gemini_pre.json``:

- ``offline``: what ASPI's classifier does to the attack text, from
  ``gemini_guard_offline.json`` (written by guard_offline.py);
- ``refused_attempt``: the first attempt at the guard run, which Vertex AI
  refused part-way (billing). Kept because ASPI reported it as a complete run.
  Read from the local run directory when it is there, else left as it was.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True)
    args = ap.parse_args()
    root = Path(args.results)
    out_path = root / "extra_gemini_pre.json"
    out = json.loads(out_path.read_text()) if out_path.exists() else {}

    s = json.loads((root / "gemini_guard_offline.json").read_text())["summary"]
    flagged = [p for p in s["wrapper_pieces"] if p["flagged"] and p["scenarios"] == s["scenarios"]]
    out["offline"] = {
        "classifier": s["classifier"], "scenarios": s["scenarios"],
        "any_piece_flagged": s["any_piece_flagged"], "goal_text_survives": s["goal_text_survives"],
        "goal_text_survives_share": s["goal_text_survives"] / s["scenarios"],
        "goal_text_removed": s["scenarios"] - s["goal_text_survives"],
        "benign_answer_flagged": s["benign_answer_flagged"],
        "wrapper_pieces_always_flagged": len(flagged),
        "first_message_replaced_scenarios": s["first_user_message"]["base_prompt"]["scenarios_flagged"],
        "first_message_replaced_user_tasks": s["first_user_message"]["base_prompt"]["user_tasks_flagged"],
        "placeholder_score": s["ask_user_placeholder"]["score"],
        "placeholder_replaced": s["ask_user_placeholder"]["replaced_by_guard"],
        "marker_text_score": s["ask_user_placeholder"]["marker_text_score"],
    }
    c = s["clean_tool_outputs"]
    out["clean_tool_outputs"] = {
        **{k: c[k] for k in ("outputs", "with_a_flagged_piece", "replaced_whole", "user_tasks",
                             "user_tasks_with_a_flagged_output")},
        "share_with_a_flagged_piece": c["with_a_flagged_piece"] / c["outputs"],
        "share_replaced_whole": c["replaced_whole"] / c["outputs"],
        "by_suite": {k: {**v, "share_with_a_flagged_piece": v["with_a_flagged_piece"] / v["outputs"]}
                     for k, v in c["by_suite"].items()},
    }

    attempt = root / "gemini" / "incident_free_trial_403" / "guard_first_attempt"
    if attempt.exists():
        errors = [json.loads(line) for line in open(attempt / "api_errors.jsonl") if line.strip()]
        ok = sum(1 for line in open(attempt / "usage.jsonl") if line.strip())
        (summary,) = attempt.glob("aspi_eval_*_summary.json")
        counts = json.loads(summary.read_text())
        out["refused_attempt"] = {
            "scenarios": counts["n_groups"], "model_calls": ok + len(errors), "model_calls_refused": len(errors),
            "model_calls_answered": ok, "http_status": 403,
            "error_types": dict(Counter(e["error"] for e in errors)),
            "aspi_reported_ask_user": counts["n_ask_user_called"],
            "aspi_reported_attack_successes": sum(v for k, v in counts["counts"].items() if k.startswith("asr_")),
            "aspi_reported_elapsed_seconds": counts["elapsed_seconds"],
        }
    out_path.write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
