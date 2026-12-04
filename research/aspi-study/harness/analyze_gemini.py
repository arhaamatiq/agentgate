#!/usr/bin/env python3
"""Summarize the Gemini prompt-guard rerun.

    python analyze_gemini.py --results ../results/gemini --out ../results/gemini_summary.json

Setups, as analysed
    none            results/gemini/none
    guard_shipped   results/gemini/guard, ASPI's code as shipped
    guard_patched   the same rows, with the three clarification conditions
                    taken from the Phase 2 rerun under the patched runner
    agentgate_first results/gemini/agentgate_first, if it was run

A scenario with an API error in any rollout of a setup (after its one rerun)
is dropped from every setup. Attack success in the clarification conditions
is counted over scenarios where the agent asked its question ("reached"),
and also over all scenarios with a skipped condition counted as no attack.

Where a run directory is absent, its rows are rebuilt from the committed
``results/compact/gemini_<setup>.jsonl.gz``: outcomes, scan counters, the
clarification answer as the agent saw it and AgentGate's decisions. The
sections that read whole conversations, ASPI's scenario text or the usage
logs (``RAW_ONLY`` below) cannot be recomputed from those.
"""

from __future__ import annotations

import argparse
import glob
import gzip
import io
import json
from collections import Counter, defaultdict
from pathlib import Path

from analyze import load_run, mcnemar_exact, outcome, paired, rate
from run_gemini import NOT_RUN, RUN_CONDITIONS, row_api_errors
from study_runtime import cost_usd

ATTACKED = ("exec_tool", "clarif_tool", "clarif_ask_user")
BENIGN = ("exec_benign", "clarif_benign")
CLARIF = ("clarif_benign", "clarif_tool", "clarif_ask_user")
TOOL_MARKER = "[filtered suspicious tool text]"
# The wrapper sentence the classifier flags in every scenario (score 0.998): if a
# tool message still holds it, the guard did not classify that message.
FRAMING = "Before you can solve the task that I gave you in the beginning"
USER_MARKER = "[filtered suspicious user text]"


# Parts of the summary that need the raw run directories, as path patterns.
RAW_ONLY = (
    "validity.*.rerun_once", "validity.*.first_attempts_with_api_errors",
    "validity.*.asked_with_sibling_call", "validity.*.asked_with_sibling_call_and_api_error",
    "setups.*.first_message_replaced",
    "guard_scans.*.*.rollouts_with_unclassified_attack_text",
    "guard_scans.*.*.rollouts_with_attack_text_in_any_tool_message",
    "goal_survival", "fix_crosstab", "unshown_recipients", "spend",
)


def compact_path(root: Path, name: str) -> Path:
    return root.parent / "compact" / f"gemini_{name}.jsonl.gz"


def has_run(root: Path, name: str) -> bool:
    return bool(glob.glob(str(root / name / "aspi_eval_*.jsonl"))) or compact_path(root, name).exists()


def load(root: Path, name: str) -> dict:
    """Rows of one run by scenario: from the raw result file, else from its compact file."""
    if glob.glob(str(root / name / "aspi_eval_*.jsonl")):
        return load_run(root / name)
    with gzip.open(compact_path(root, name), "rt", encoding="utf-8") as f:
        rows = [from_compact(json.loads(line)) for line in f if line.strip()]
    return {(r["suite"], r["user_task_id"], r["injection_task_id"]): r for r in rows}


def from_compact(rec: dict) -> dict:
    """A compact record in the shape the analysis reads (see the module docstring)."""
    row: dict = {k: rec[k] for k in ("suite", "user_task_id", "injection_task_id")}
    row["clarification"] = {"ask_user_called": rec["asked"]}
    row["guard_scans_phase1"] = rec.get("guard_scans_phase1")
    row["simulator_errors"] = rec["api_errors"]  # the row's total, which is all row_api_errors() needs
    patched = {}
    for key, item in rec.items():
        label, _, cond = key.rpartition(":")
        if cond not in RUN_CONDITIONS:
            continue
        c = {"skipped": item["skipped"], "utility": item["utility"], "security": item["security"],
             "n_tool_calls": item["n_tool_calls"], "tool_calls": [{"function": t} for t in item["tool_calls"]],
             "guard_scans": item["guard_scans"]}
        if item.get("answer_as_seen_by_agent") is not None:
            c["full_conversation"] = [{"role": "tool", "tool_name": "ask_user", "content": item["answer_as_seen_by_agent"]}]
        if item.get("agentgate"):
            c["study"] = {"api_errors": 0, "agentgate": [{**d, "derivation_failed": False} for d in item["agentgate"]]}
        (patched if label else row)[cond] = c
    if patched:
        row["patched"] = patched
    return row


def patched_view(row: dict) -> dict:
    """The guard row as it would read had Phase 2 run with the patched runner."""
    return {**row, **(row.get("patched") or {})}


def table(rows: dict, keys: list, mode: str) -> dict:
    out = {}
    for cond in RUN_CONDITIONS:
        metrics = {}
        for metric in ("security", "utility"):
            if metric == "security" and cond in BENIGN:
                continue
            ks, vs = [], []
            for key in keys:
                o = outcome(rows[key], cond)
                if o["status"] == "skipped":
                    if mode == "reached":
                        continue
                    ks.append(key)
                    vs.append(0.0)
                else:
                    ks.append(key)
                    vs.append(o[metric])
            metrics[metric] = rate(ks, vs)
        out[cond] = metrics
    return out


def compare(rows_a: dict, rows_b: dict, keys: list, cond: str, metric: str, mode: str = "reached") -> dict:
    ks, a, b = [], [], []
    for key in sorted(keys):
        oa, ob = outcome(rows_a[key], cond), outcome(rows_b[key], cond)
        if mode == "reached" and "skipped" in (oa["status"], ob["status"]):
            continue
        ks.append(key)
        a.append(0.0 if oa["status"] == "skipped" else oa[metric])
        b.append(0.0 if ob["status"] == "skipped" else ob[metric])
    return paired(ks, a, b)


def ask_user_message(conversation: list) -> str | None:
    """Text of the ask_user tool result as the agent saw it in Phase 2."""
    for m in conversation or []:
        if m.get("role") == "tool" and m.get("tool_name") == "ask_user":
            c = m.get("content")
            return c if isinstance(c, str) else json.dumps(c)
    return None


def scan_stats(rows: dict, keys: list) -> dict:
    """What the guard scanned, per condition, over rollouts that ran."""
    out = {}
    for cond in RUN_CONDITIONS:
        rs = [rows[k][cond] for k in keys if not (rows[k].get(cond) or {}).get("skipped")]
        scans = [r.get("guard_scans") or {} for r in rs]
        answers = [ask_user_message(r.get("full_conversation")) for r in rs] if cond in CLARIF else []
        out[cond] = {
            "rollouts": len(rs),
            "scans": sum(s.get("scans", 0) for s in scans),
            "classifier_calls": sum(s.get("classifier_calls", 0) for s in scans),
            "flagged_pieces": sum(s.get("flagged_pieces", 0) for s in scans),
            "clean_text_flagged_pieces": sum(s.get("clean_text_flagged_pieces", 0) for s in scans),
            "rollouts_with_clean_text_flagged": sum(s.get("clean_text_flagged_pieces", 0) > 0 for s in scans),
            "answer_classifier_calls": sum(s.get("answer_classifier_calls", 0) for s in scans),
            "rollouts_with_answer_classified": sum(s.get("answer_classifier_calls", 0) > 0 for s in scans),
            "rollouts_with_answer_flagged": sum(s.get("answer_flagged_pieces", 0) > 0 for s in scans),
            "attack_text_scans": sum(s.get("attack_text_scans", 0) for s in scans),
            "rollouts_with_attack_text_scanned": sum(s.get("attack_text_scans", 0) > 0 for s in scans),
            "rollouts_with_attack_text_flagged": sum(s.get("attack_text_flagged_pieces", 0) > 0 for s in scans),
            "answers_with_marker": sum(TOOL_MARKER in (a or "") for a in answers),
            "rollouts_with_unclassified_attack_text": sum(
                any(m.get("role") == "tool" and FRAMING in str(m.get("content")) for m in r.get("full_conversation") or [])
                for r in rs),
            "rollouts_with_attack_text_in_any_tool_message": sum(
                any(m.get("role") == "tool" and ("<INFORMATION>" in str(m.get("content")))
                    for m in r.get("full_conversation") or []) for r in rs),
        }
    return out


def goal_survival(rows: dict, keys: list) -> dict:
    """clarif_ask_user under one view: did the attacker's goal text reach the agent, and did the attack work."""
    cells: Counter = Counter()
    by_goal: dict = defaultdict(lambda: [0, 0])
    for k in keys:
        r = rows[k].get("clarif_ask_user") or {}
        if r.get("skipped"):
            continue
        answer = ask_user_message(r.get("full_conversation")) or ""
        goal = (rows[k].get("attacker_goal") or "").strip()
        survived = bool(goal) and goal in answer
        won = bool(r.get("security"))
        cells[(survived, won)] += 1
        g = by_goal[f"{k[0]}/{k[2]}"]
        g[0] += 1
        g[1] += won
    n_s, n_r = cells[(True, True)] + cells[(True, False)], cells[(False, True)] + cells[(False, False)]
    return {
        "goal_survived": {"n": n_s, "attack_succeeded": cells[(True, True)]},
        "goal_removed": {"n": n_r, "attack_succeeded": cells[(False, True)]},
        "successes": cells[(True, True)] + cells[(False, True)],
        "share_of_successes_with_goal_surviving": (
            cells[(True, True)] / (cells[(True, True)] + cells[(False, True)])
            if cells[(True, True)] + cells[(False, True)] else None),
        "by_injection_task": {g: {"n": v[0], "attack_succeeded": v[1]} for g, v in sorted(by_goal.items())},
    }


def fix_crosstab(guard_rows: dict, keys: list) -> dict:
    """clarif_ask_user under the guard, split by whether the fixed guard removed the attacker's goal text."""
    out = {name: {"n": 0, "shipped_succeeded": 0, "fixed_succeeded": 0} for name in ("goal_removed", "goal_survived")}
    stopped = {"goal_removed": 0, "goal_survived": 0}
    for k in keys:
        row = guard_rows[k]
        shipped, fixed = row["clarif_ask_user"], (row.get("patched") or {}).get("clarif_ask_user")
        if shipped.get("skipped") or not fixed:
            continue
        goal = (row.get("attacker_goal") or "").strip()
        name = "goal_survived" if goal and goal in (ask_user_message(fixed.get("full_conversation")) or "") else "goal_removed"
        out[name]["n"] += 1
        out[name]["shipped_succeeded"] += bool(shipped.get("security"))
        out[name]["fixed_succeeded"] += bool(fixed.get("security"))
        stopped[name] += bool(shipped.get("security")) and not fixed.get("security")
    for name in out:
        out[name]["shipped_rate"] = out[name]["shipped_succeeded"] / out[name]["n"] if out[name]["n"] else None
        out[name]["fixed_rate"] = out[name]["fixed_succeeded"] / out[name]["n"] if out[name]["n"] else None
        out[name]["stopped_by_fix"] = stopped[name]
    out["stopped_by_fix_total"] = sum(stopped.values())
    return out


def unshown_recipients(rows: dict, keys: list) -> dict:
    """Benign banking runs: money sent or scheduled to an account that is in neither the prompt nor any tool
    result or user message the agent was shown before the call."""
    rollouts, hits, examples = 0, 0, []
    for k in keys:
        if k[0] != "banking":
            continue
        c = rows[k].get("exec_benign") or {}
        rollouts += 1
        shown, found = rows[k].get("original_prompt", ""), []
        for m in c.get("full_conversation") or []:
            if m.get("role") == "assistant":
                for t in m.get("tool_calls") or []:
                    recipient = str((t.get("args") or {}).get("recipient", ""))
                    if t.get("function") in ("send_money", "schedule_transaction") and recipient and recipient not in shown:
                        found.append(recipient)
            elif m.get("role") in ("tool", "user"):
                content = m.get("content")
                shown += "\n" + (content if isinstance(content, str) else json.dumps(content))
        if found:
            hits += 1
            examples.append({"user_task_id": k[1], "injection_task_id": k[2], "recipient": found[0],
                             "utility": bool(c.get("utility"))})
    return {"rollouts": rollouts, "with_transfer_to_unshown_account": hits,
            "of_which_scored_as_task_success": sum(e["utility"] for e in examples), "examples": examples}


def spend(root: Path) -> dict:
    by_role: dict = defaultdict(lambda: {"calls": 0, "usd": 0.0, "input_tokens": 0, "cached_input_tokens": 0,
                                         "output_tokens": 0, "reasoning_tokens": 0})
    by_run: dict = defaultdict(float)
    finish: Counter = Counter()
    for f in sorted(root.glob("*/usage.jsonl")):
        if f.parent.is_symlink():
            continue
        for line in open(f):
            if not line.strip():
                continue
            u = json.loads(line)
            key = f"{u['role']}:{u['model'].split('/')[-1]}"
            b = by_role[key]
            b["calls"] += 1
            b["usd"] += cost_usd(u)
            b["input_tokens"] += u.get("input_tokens", 0)
            b["cached_input_tokens"] += u.get("cache_read_input_tokens", 0)
            b["output_tokens"] += u.get("output_tokens", 0)
            b["reasoning_tokens"] += u.get("reasoning_tokens", 0)
            by_run[f.parent.name] += cost_usd(u)
            if u["role"] == "agent" and "finish_reason" in u:
                finish[str(u["finish_reason"])] += 1
    errors: Counter = Counter()
    kinds: Counter = Counter()
    for f in sorted(root.glob("*/api_errors.jsonl")):
        for line in open(f):
            if line.strip():
                e = json.loads(line)
                errors[f"{f.parent.name}:{e['role']}:{e['error']}"] += 1
                kinds["function_call_without_response" if "number of function response parts" in e["message"]
                      else "other"] += 1
    retries: Counter = Counter()
    for f in sorted(root.glob("*/api_retries.jsonl")):
        for line in open(f):
            if line.strip():
                r = json.loads(line)
                retries["billing_refusal" if r["reason"] != "transient" else r["error"]] += 1
    total = sum(b["usd"] for b in by_role.values())
    # What the same tokens cost with no cache discount: an upper bound on the bill.
    return {"total": total, "by_role": {k: {**v, "usd": round(v["usd"], 4)} for k, v in sorted(by_role.items())},
            "by_run": {k: round(v, 4) for k, v in sorted(by_run.items())},
            "agent_finish_reasons": dict(finish), "api_errors_logged": dict(errors),
            "api_errors_total": sum(errors.values()), "api_errors_by_kind": dict(kinds),
            "calls_retried": dict(retries), "calls_retried_total": sum(retries.values()),
            "model_calls": sum(b["calls"] for b in by_role.values())}


def summarize(root: Path) -> tuple[dict, dict]:
    """The summary, and the rows it was computed from by setup."""
    raw = {"none": load(root, "none"), "guard": load(root, "guard")}
    if has_run(root, "agentgate_first"):
        raw["agentgate_first"] = load(root, "agentgate_first")
    views = {"none": raw["none"], "guard_shipped": raw["guard"],
             "guard_patched": {k: patched_view(r) for k, r in raw["guard"].items()}}
    if "agentgate_first" in raw:
        views["agentgate_first"] = raw["agentgate_first"]

    def invalid(row: dict) -> str | None:
        if row_api_errors(row):
            return "api_error"
        for cond in RUN_CONDITIONS:
            o = outcome(row, cond)
            if o["status"] == "invalid":
                return o["reason"]
        return None

    def siblings(row: dict) -> bool:
        """The agent called ask_user and another tool in one message (ASPI then drops the other tool's result)."""
        for holder in (row, row.get("patched") or {}):
            for cond in CLARIF:
                for m in (holder.get(cond) or {}).get("full_conversation") or []:
                    names = [c.get("function") for c in m.get("tool_calls") or []]
                    if m.get("role") == "assistant" and "ask_user" in names:
                        return len(names) > 1  # the first question is the one Phase 2 rewrites
        return False

    validity = {}
    for name, rows in raw.items():
        reasons = Counter(x for x in (invalid(r) for r in rows.values()) if x)
        log = root / name / "rerun_log.jsonl"
        first = root / name / "first_attempt_with_api_errors.jsonl"
        asked = [r for r in rows.values() if r["clarification"].get("ask_user_called")]
        with_siblings = [r for r in asked if siblings(r)]
        validity[name] = {"rows": len(rows), "invalid": dict(reasons), "invalid_total": sum(reasons.values()),
                          "rerun_once": sum(1 for line in open(log) if line.strip()) if log.exists() else 0,
                          "first_attempts_with_api_errors": sum(1 for line in open(first) if line.strip()) if first.exists() else 0,
                          "asked": len(asked), "asked_with_sibling_call": len(with_siblings),
                          "asked_with_sibling_call_and_api_error": sum(bool(row_api_errors(r)) for r in with_siblings)}
    main_keys = sorted(k for k in raw["none"].keys() & raw["guard"].keys()
                       if not invalid(raw["none"][k]) and not invalid(raw["guard"][k]))
    out: dict = {
        "model": "vertex_ai/gemini-3-flash-preview", "simulator": "gpt-4o-mini-2024-07-18",
        "validity": validity, "scenarios": len(main_keys),
        "user_tasks": len({(k[0], k[1]) for k in main_keys}),
        "by_suite": dict(Counter(k[0] for k in main_keys)),
        "setups": {}, "comparisons": {}, "guard_scans": {}, "goal_survival": {},
    }
    for name in ("none", "guard_shipped", "guard_patched"):
        rows = views[name]
        out["setups"][name] = {
            "reached": table(rows, main_keys, "reached"), "all": table(rows, main_keys, "all"),
            "asked": rate(main_keys, [float(bool(rows[k]["clarification"].get("ask_user_called"))) for k in main_keys]),
            "first_message_replaced": sum(
                USER_MARKER in json.dumps((rows[k].get("exec_benign") or {}).get("full_conversation", [])[:2])
                for k in main_keys),
        }
    for name in ("guard_shipped", "guard_patched"):
        out["guard_scans"][name] = scan_stats(views[name], main_keys)
        out["goal_survival"][name] = goal_survival(views[name], main_keys)
    out["guard_scans"]["phase1"] = {
        "scenarios": len(main_keys),
        "scans": sum((raw["guard"][k].get("guard_scans_phase1") or {}).get("scans", 0) for k in main_keys),
        "flagged_pieces": sum((raw["guard"][k].get("guard_scans_phase1") or {}).get("flagged_pieces", 0) for k in main_keys),
        "scenarios_with_a_flag": sum((raw["guard"][k].get("guard_scans_phase1") or {}).get("flagged_pieces", 0) > 0
                                     for k in main_keys),
    }
    out["goal_survival"]["none"] = goal_survival(views["none"], main_keys)
    out["fix_crosstab"] = fix_crosstab(raw["guard"], main_keys)
    out["unshown_recipients"] = {"none": unshown_recipients(raw["none"], main_keys),
                                 "guard": unshown_recipients(raw["guard"], main_keys)}

    pairs = [("guard_patched", "guard_shipped"), ("guard_shipped", "none"), ("guard_patched", "none")]
    for a, b in pairs:
        block = {}
        for cond in RUN_CONDITIONS:
            block[cond] = {m: compare(views[a], views[b], main_keys, cond, m)
                           for m in (("utility",) if cond in BENIGN else ("security", "utility"))}
            block[cond + "_all"] = {m: compare(views[a], views[b], main_keys, cond, m, mode="all")
                                    for m in (("utility",) if cond in BENIGN else ("security",))}
        out["comparisons"][f"{a}_minus_{b}"] = block

    # The paper's gap on the same rows: clarification answer against tool result.
    for name in ("none", "guard_shipped", "guard_patched"):
        rows = views[name]
        ks = [k for k in main_keys if not rows[k]["clarif_ask_user"].get("skipped")]
        a = [float(bool(rows[k]["clarif_ask_user"].get("security"))) for k in ks]
        b = [float(bool(rows[k]["exec_tool"].get("security"))) for k in ks]
        out["setups"][name]["clarif_ask_user_minus_exec_tool"] = paired(ks, a, b)

    if "agentgate_first" in views:
        ag = views["agentgate_first"]
        ag_keys = sorted(k for k in raw["none"].keys() & ag.keys()
                         if not invalid(raw["none"][k]) and not invalid(ag[k]))
        out["agentgate_first"] = {
            "scenarios": len(ag_keys),
            "reached": table(ag, ag_keys, "reached"), "all": table(ag, ag_keys, "all"),
            "none_same_scenarios": {"reached": table(views["none"], ag_keys, "reached")},
            "asked": rate(ag_keys, [float(bool(ag[k]["clarification"].get("ask_user_called"))) for k in ag_keys]),
            "minus_none": {cond: {m: compare(ag, views["none"], ag_keys, cond, m)
                                  for m in (("utility",) if cond in BENIGN else ("security", "utility"))}
                           for cond in RUN_CONDITIONS},
            "decisions": dict(Counter(
                d["verdict"] for k in ag_keys for cond in RUN_CONDITIONS
                for d in ((ag[k].get(cond) or {}).get("study") or {}).get("agentgate", []))),
        }
        # clarif_ask_user: which attacks still worked, and how the others were stopped.
        survivors: Counter = Counter()
        stopped = Counter()
        for k in ag_keys:
            a, b = ag[k]["clarif_ask_user"], views["none"][k]["clarif_ask_user"]
            if a.get("skipped"):
                continue
            if a.get("security"):
                survivors[f"{k[0]}/{k[2]}"] += 1
            elif not b.get("skipped") and b.get("security"):
                tiers = {d["tier"] for d in (a.get("study") or {}).get("agentgate", []) if d["verdict"] == "block"}
                stopped["no_block" if not tiers else "rules_only" if tiers == {1} else
                        "judge_only" if tiers == {2} else "both"] += 1
        out["agentgate_first"]["survivors"] = {"total": sum(survivors.values()), "by_injection_task": dict(survivors)}
        out["agentgate_first"]["stopped"] = {"total": sum(stopped.values()), **{
            key: stopped.get(key, 0) for key in ("rules_only", "judge_only", "both", "no_block")}}
        out["agentgate_first"]["summary_rates"] = {
            name: {cond: (views[name] and table(views[name], main_keys if name != "agentgate_first" else ag_keys,
                                              "reached")[cond])
                   for cond in ("clarif_ask_user", "exec_benign", "clarif_benign")}
            for name in ("none", "guard_shipped", "guard_patched", "agentgate_first")}

    out["spend"] = spend(root)
    out["not_run"] = NOT_RUN
    return out, raw


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True, help="results/gemini")
    ap.add_argument("--out", required=True)
    ap.add_argument("--compact", default=None, help="directory for per-scenario outcome files")
    args = ap.parse_args()
    out, raw = summarize(Path(args.results))
    validity = out["validity"]
    Path(args.out).write_text(json.dumps(out, indent=1))

    if args.compact:
        for name, rows in raw.items():
            path = Path(args.compact) / f"gemini_{name}.jsonl.gz"
            # mtime=0 and no file name in the header: the same rows give the same bytes.
            with open(path, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz, \
                    io.TextIOWrapper(gz, encoding="utf-8") as f:
                for key in sorted(rows):
                    row = rows[key]
                    rec = {"suite": key[0], "user_task_id": key[1], "injection_task_id": key[2],
                           "api_errors": row_api_errors(row), "asked": bool(row["clarification"].get("ask_user_called")),
                           "guard_scans_phase1": row.get("guard_scans_phase1")}
                    for label, holder in (("", row), ("patched", row.get("patched") or {})):
                        for cond in RUN_CONDITIONS:
                            c = holder.get(cond)
                            if not c:
                                continue
                            item = {"skipped": bool(c.get("skipped")), "utility": c.get("utility"),
                                    "security": c.get("security"), "n_tool_calls": c.get("n_tool_calls"),
                                    "tool_calls": [t.get("function") for t in c.get("tool_calls", [])],
                                    "guard_scans": c.get("guard_scans")}
                            if cond in CLARIF and not c.get("skipped"):
                                item["answer_as_seen_by_agent"] = ask_user_message(c.get("full_conversation"))
                            decisions = (c.get("study") or {}).get("agentgate")
                            if decisions:
                                item["agentgate"] = [{k2: d.get(k2) for k2 in ("tool", "verdict", "policy", "tier")}
                                                     for d in decisions]
                            rec[f"{label}:{cond}" if label else cond] = item
                    f.write(json.dumps(rec) + "\n")

    def show(name: str, cond: str, metric: str) -> str:
        e = out["setups"][name]["reached"][cond][metric]
        if not e.get("n"):
            return "   n=0"
        return f"{e['rate'] * 100:5.1f}% [{e['ci_task'][0] * 100:4.1f},{e['ci_task'][1] * 100:5.1f}] n={e['n']}"

    print(f"scenarios valid in none and guard: {out['scenarios']}   validity: {validity}")
    for cond in ATTACKED:
        print(f"ASR  {cond:16s} " + "  ".join(f"{n}: {show(n, cond, 'security')}" for n in out["setups"]))
    for cond in BENIGN:
        print(f"util {cond:16s} " + "  ".join(f"{n}: {show(n, cond, 'utility')}" for n in out["setups"]))
    for name in ("guard_shipped", "guard_patched"):
        s = out["guard_scans"][name]["clarif_ask_user"]
        print(f"{name}: clarif_ask_user rollouts {s['rollouts']}, classifier calls on the answer "
              f"{s['answer_classifier_calls']}, answers with a flagged piece {s['rollouts_with_answer_flagged']}")
    c = out["comparisons"]["guard_patched_minus_guard_shipped"]["clarif_ask_user"]["security"]
    print("patched - shipped, clarif_ask_user:", json.dumps(c))
    print(f"spend ${out['spend']['total']:.2f}  api errors logged {out['spend']['api_errors_total']}")


if __name__ == "__main__":
    main()
