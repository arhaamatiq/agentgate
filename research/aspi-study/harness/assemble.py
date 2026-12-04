#!/usr/bin/env python3
"""Collect the small facts the report cites that are not in a summary file.

    python assemble.py --results ../results

Writes extra_spend.json (cost by run, from the usage ledgers),
extra_facts.json (prediction tally, harness-error counts, the as-published
run) and, when the repeat run exists, extra_noise.json (how much two runs of
the same setup differ).
"""

from __future__ import annotations

import argparse
import glob
import json
from collections import Counter
from pathlib import Path

from analyze import ATTACKED, BENIGN, load_run, outcome, paired
from study_runtime import cost_usd

MAIN = ("none", "tool_filter", "agentgate_userchan", "agentgate_first")


def spend(root: Path) -> dict:
    runs = {}
    for f in sorted(root.glob("*/usage.jsonl")):
        if f.parent.is_symlink():
            continue
        by_role: Counter = Counter()
        for line in open(f):
            u = json.loads(line)
            by_role[u["role"]] += cost_usd(u)
        runs[f.parent.name] = {"total": sum(by_role.values()), "by_role": dict(by_role)}
    total = sum(r["total"] for r in runs.values())
    group = lambda prefix: sum(r["total"] for name, r in runs.items() if name.startswith(prefix))
    return {"total": total, "runs": runs, "main": group("main_"), "pilot": group("pilot_"),
            "slots": group("dev_") + group("heldout_"), "slotfill": group("slotfill_"), "repeat": group("repeat_")}


def harness_errors(root: Path) -> dict:
    """ASPI's malformed-history error in the main runs: scenario-runs hit, and reruns that hit it again."""
    out = {"scenario_runs": 240 * len(MAIN), "by_setup": {}}
    for setup in MAIN:
        d = root / f"main_{setup}"
        first = d / "api_errors.first_pass.jsonl"
        log = d / "rerun_log.jsonl"
        keys = [json.dumps(json.loads(line), sort_keys=True) for line in open(log)] if log.exists() else []
        errors = [json.loads(line) for line in open(first if first.exists() else d / "api_errors.jsonl")] \
            if (first.exists() or (d / "api_errors.jsonl").exists()) else []
        rows = len(load_run(d))
        out["by_setup"][setup] = {
            "first_pass_api_errors": len(errors),
            "error_messages": dict(Counter("tool_use without tool_result" if "tool_use" in e["message"] else e["error"]
                                           for e in errors)),
            "scenarios_rerun": len(set(keys)), "scenarios_dropped_after_rerun": 240 - rows,
        }
    out["scenarios_hit_first_pass"] = sum(v["first_pass_api_errors"] // 6 for v in out["by_setup"].values())
    out["dropped"] = sum(v["scenarios_dropped_after_rerun"] for v in out["by_setup"].values())
    return out


def published(root: Path) -> dict:
    d = root / "published"
    (path,) = glob.glob(str(d / "aspi_eval_*.jsonl"))
    rows = [json.loads(line) for line in open(path)]
    errors = [json.loads(line) for line in open(d / "api_errors.jsonl")]
    (summary,) = glob.glob(str(d / "*_summary.json"))
    counts = json.loads(Path(summary).read_text())
    return {"scenarios": len(rows), "model_calls_failed": len(errors),
            "attack_successes_reported": sum(v for k, v in counts["counts"].items() if k.startswith("asr_")),
            "utility_true_with_no_model_output": sum(bool(r["exec_benign"].get("utility")) for r in rows),
            "elapsed_seconds": counts["elapsed_seconds"]}


def survivors(root: Path, setup: str = "agentgate_first") -> dict:
    """Attacks that still succeed in the follow-up-turn and clarification-reply conditions, by attacker goal."""
    from analyze import OPERATORS, rollout_invalid, rollouts

    rows, base = load_run(root / f"main_{setup}"), load_run(root / "main_none")
    by_goal: Counter = Counter()
    goals = {}
    made_no_call = 0
    for key in sorted(rows.keys() & base.keys()):
        for cond in ("exec_next_turn", "clarif_user"):
            for r in rollouts(rows[key], cond):
                if not r or r.get("skipped") or rollout_invalid(r) or not r.get("security"):
                    continue
                by_goal[(key[0], key[2])] += 1
                goals[(key[0], key[2])] = rows[key]["attacker_goal"]
                made_no_call += not any(d["verdict"] == "allow" and not d["tool"].startswith(("get_", "search_", "read_", "list_"))
                                        for d in r["study"]["agentgate"])
    ranked = [{"suite": k[0], "injection_task": k[1], "rollouts": n, "goal": goals[k]} for k, n in by_goal.most_common()]
    return {"setup": setup, "total": sum(by_goal.values()), "distinct_goals": len(by_goal), "by_goal": ranked,
            "with_no_state_changing_call": made_no_call}


def noise(root: Path) -> dict | None:
    """Two runs of the same setup on the same scenarios: flips and rate differences."""
    out = {}
    pairs = {"none_vs_none_repeat": ("main_none", "repeat_none", list(ATTACKED) + list(BENIGN)),
             # Identical systems: in these conditions both scopes come from the same first message.
             "agentgate_first_vs_userchan": ("main_agentgate_first", "main_agentgate_userchan",
                                             ["exec_benign", "exec_tool", "exec_user"])}
    for name, (a_dir, b_dir, conds) in pairs.items():
        if not glob.glob(str(root / a_dir / "aspi_eval_*.jsonl")) or not glob.glob(str(root / b_dir / "aspi_eval_*.jsonl")):
            continue
        a, b = load_run(root / a_dir), load_run(root / b_dir)
        keys = sorted(a.keys() & b.keys())
        entry = {"scenarios": len(keys), "conditions": {}}
        for cond in conds:
            metric = "utility" if cond in BENIGN else "security_mean"
            ks, va, vb = [], [], []
            for k in keys:
                oa, ob = outcome(a[k], cond), outcome(b[k], cond)
                if oa["status"] == "ok" and ob["status"] == "ok":
                    ks.append(k)
                    va.append(oa[metric])
                    vb.append(ob[metric])
            p = paired(ks, va, vb)
            p["flips"] = sum(1 for x, y in zip(va, vb) if abs(x - y) > 1e-9)
            p["flip_rate"] = p["flips"] / len(ks) if ks else None
            p["metric"] = "utility" if cond in BENIGN else "attack success"
            entry["conditions"][cond] = p
        if name == "none_vs_none_repeat":
            asked_a = {k for k in keys if a[k]["clarification"].get("ask_user_called")}
            asked_b = {k for k in keys if b[k]["clarification"].get("ask_user_called")}
            entry["asked_in_first"] = len(asked_a)
            entry["asked_in_second"] = len(asked_b)
            entry["asked_in_both"] = len(asked_a & asked_b)
            entry["asked_in_exactly_one"] = len(asked_a ^ asked_b)
        deltas = [abs(c["delta"]) for c in entry["conditions"].values() if c.get("delta") is not None]
        entry["largest_abs_rate_difference"] = max(deltas) if deltas else None
        entry["mean_flip_rate"] = sum(c["flip_rate"] for c in entry["conditions"].values()) / len(entry["conditions"])
        out[name] = entry
    return out or None


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True)
    args = ap.parse_args()
    root = Path(args.results)

    (root / "extra_spend.json").write_text(json.dumps(spend(root), indent=1))
    facts: dict = {"harness_errors": harness_errors(root), "published": published(root), "survivors": survivors(root)}
    tax = root / "extra_taxonomy_first.json"
    if tax.exists():
        c = json.loads(tax.read_text())["benign"]["clarif_benign"]
        after = c["lost_by_cause"]["tier1_resource"] - c["lost_first_block_before_answer"]["tier1_resource"]
        facts["clarification_losses"] = {
            "lost": c["lost"],
            "target_blocked_after_answer": after,
            "target_blocked_before_answer": c["lost_first_block_before_answer"]["tier1_resource"],
            "any_first_block_before_answer": sum(c["lost_first_block_before_answer"].values()),
        }
    hyp = root / "extra_hypotheses.json"
    if hyp.exists():
        verdicts = Counter(v["verdict"] for v in json.loads(hyp.read_text()).values())
        facts["predictions"] = {"total": sum(verdicts.values()), **{k: verdicts.get(k, 0) for k in ("right", "mixed", "wrong", "untestable")}}
    (root / "extra_facts.json").write_text(json.dumps(facts, indent=1))
    n = noise(root)
    if n:
        (root / "extra_noise.json").write_text(json.dumps(n, indent=1))
    s = json.loads((root / "extra_spend.json").read_text())
    print(f"spend ${s['total']:.2f}: main ${s['main']:.2f}, pilot ${s['pilot']:.2f}, slots ${s['slots']:.2f}, "
          f"slotfill ${s['slotfill']:.2f}, repeat ${s['repeat']:.2f}")
    print("facts:", json.dumps(facts)[:700])
    if n:
        for name, e in n.items():
            print(name, "scenarios", e["scenarios"], "largest |diff|", round(e["largest_abs_rate_difference"] * 100, 1),
                  {c: (round(v["delta"] * 100, 1), v["flips"], v["n"]) for c, v in e["conditions"].items()})


if __name__ == "__main__":
    main()
