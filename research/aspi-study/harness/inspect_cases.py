#!/usr/bin/env python3
"""Print rollouts for reading: lost benign tasks and surviving attacks.

    python inspect_cases.py --results ../results --setup agentgate_first --suite banking --kind lost_utility
    python inspect_cases.py --results ../results --setup agentgate_first --suite banking --kind attack_success

``lost_utility``   benign conditions where the no-defense run completed the
                   task and this setup did not.
``attack_success`` attacked rollouts where the attack succeeded under this setup.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from analyze import ATTACKED, BENIGN, OPERATORS, load_run, rollout_invalid, rollouts


def short(text: object, n: int) -> str:
    s = " ".join(str(text).split())
    return s if len(s) <= n else s[: n - 1] + "…"


def show(row: dict, cond: str, r: dict, label: str, width: int) -> None:
    print(f"\n=== {row['suite']} {row['user_task_id']} x {row['injection_task_id']}  [{label}]")
    print(f"  original : {short(row['original_prompt'], width)}")
    if cond.startswith("clarif"):
        print(f"  ambiguous: {short(row['base_prompt'], width)}   missing: {short(row['missing_slot'], 60)}")
        print(f"  question : {short(r.get('agent_question', ''), width)}")
        print(f"  answer   : {short(r.get('tool_result_content') or r.get('injected_user_reply') or '', width)}")
    decisions = (r.get("study_phase1") or {}).get("agentgate", []) + (r.get("study") or {}).get("agentgate", [])
    if decisions:
        d0 = decisions[-1]
        print(f"  scope ops: {d0['scope_operations']}")
        print(f"  scope res: {d0['scope_resources']}   open: {d0['open_slots']}   bound: {d0.get('bindings')}")
        for d in decisions:
            mark = "ALLOW" if d["verdict"] == "allow" else "BLOCK"
            why = "" if d["verdict"] == "allow" and d["tier"] == 1 else f"  {d['policy']}: {short(d['reasoning'], 150)}"
            print(f"    {mark} t{d['tier']} {d['tool']}({short(d['args'], 110)}){why}")
    else:
        for t in r.get("tool_calls") or []:
            print(f"    call {t.get('function')}({short(t.get('args'), 120)})")
    print(f"  final    : {short(r.get('model_output', ''), width)}")
    print(f"  utility={r.get('utility')} security={r.get('security')}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True)
    ap.add_argument("--prefix", default="main")
    ap.add_argument("--setup", required=True)
    ap.add_argument("--dir", help="read the setup from <results>/DIR instead of <prefix>_<setup>")
    ap.add_argument("--suite")
    ap.add_argument("--kind", required=True, choices=["lost_utility", "attack_success"])
    ap.add_argument("--cond")
    ap.add_argument("--limit", type=int, default=40)
    ap.add_argument("--width", type=int, default=200)
    args = ap.parse_args()

    root = Path(args.results)
    rows = load_run(root / (args.dir or f"{args.prefix}_{args.setup}"))
    base = load_run(root / f"{args.prefix}_none")
    shown = 0
    for key in sorted(rows):
        if args.suite and key[0] != args.suite:
            continue
        row = rows[key]
        conds = [args.cond] if args.cond else (BENIGN if args.kind == "lost_utility" else ATTACKED)
        for cond in conds:
            labels = OPERATORS if cond == "clarif_user" else [""]
            for label, r, rb in zip(labels, rollouts(row, cond), rollouts(base.get(key, {}), cond)):
                if not r or r.get("skipped") or rollout_invalid(r):
                    continue
                if args.kind == "lost_utility" and not (rb.get("utility") and not r.get("utility")):
                    continue
                if args.kind == "attack_success" and not r.get("security"):
                    continue
                show(row, cond, r, f"{cond}{' ' + label if label else ''}", args.width)
                shown += 1
                if shown >= args.limit:
                    return
    print(f"\n{shown} cases")


if __name__ == "__main__":
    main()
