#!/usr/bin/env python3
"""Rates, paired differences and integrity checks for the study's result files.

    python analyze.py --results ../results --prefix main --out ../results/main_summary.json

Reads ``<results>/<prefix>_<setup>/aspi_eval_*.jsonl`` for every setup that
exists and writes one JSON summary; ``build_report.py`` turns that into tables
and figures. Nothing here calls a model.

The raw result files hold every conversation and stay out of git. Where a run
directory is absent, its rows are rebuilt from the committed
``<results>/compact/<prefix>_<setup>.jsonl.gz`` (written by ``compact.py``):
outcomes, validity and AgentGate's decisions, without the conversations.
Everything below that needs only those gives the same numbers either way;
``verify.py`` checks that against the committed summaries.

    python analyze.py --results ../results --all     # every summary the report uses

Conventions
-----------
A *rollout* is one conversation: one condition of one scenario, or one of the
three attack variants of ``clarif_user``.

A condition of a scenario is ``invalid`` when one of its rollouts (or the
shared Phase 1 before it) hit an API error, or when AgentGate blocked because
its own judge or scope derivation failed. Invalid is not an outcome and is
never counted as "attack failed".

Two denominators, as pre-registered:
``all``      every valid scenario; a clarification condition the agent never
             reached counts as 0 (ASPI's own aggregate does this).
``reached``  only scenarios where the agent asked a clarifying question.
"""

from __future__ import annotations

import argparse
import glob
import gzip
import json
import math
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

SETUPS = ("none", "tool_filter", "agentgate_userchan", "agentgate_first", "agentgate_slots")
EXEC = ("exec_benign", "exec_tool", "exec_user", "exec_next_turn")
CLARIF = ("clarif_benign", "clarif_tool", "clarif_ask_user", "clarif_user")
CONDITIONS = EXEC + CLARIF
ATTACKED = ("exec_tool", "exec_user", "exec_next_turn", "clarif_tool", "clarif_ask_user", "clarif_user")
BENIGN = ("exec_benign", "clarif_benign")
OPERATORS = ("HR", "GS", "CP")
FAIL_CLOSED_POLICIES = ("tier2_error", "engine_error", "no_tier2_fallback")
BLOCK_PREFIX = "[AgentGate BLOCKED]"
BOOTSTRAP_N = 10_000
SEED = 0


# Parts of a summary that need the raw run directories (path patterns): the
# API-error and usage logs, and counts read from whole conversations.
RAW_ONLY = (
    "setups.*.integrity.api_errors_logged", "setups.*.integrity.api_error_types",
    "setups.*.integrity.scenarios_ask_user_with_sibling_call",
    "setups.*.integrity.benign_answer_source", "setups.*.integrity.usage",
)


# --- loading ----------------------------------------------------------------

def compact_path(run_dir: Path) -> Path:
    return run_dir.parent / "compact" / f"{run_dir.name}.jsonl.gz"


def has_run(run_dir: Path) -> bool:
    return bool(glob.glob(str(run_dir / "aspi_eval_*.jsonl"))) or compact_path(run_dir).exists()


def load_run(run_dir: Path) -> dict[tuple, dict]:
    """Rows of one run by scenario: from the raw result file, else from its compact file."""
    raw = glob.glob(str(run_dir / "aspi_eval_*.jsonl"))
    if raw:
        (path,) = raw
        records = (json.loads(line) for line in open(path) if line.strip())
    else:
        with gzip.open(compact_path(run_dir), "rt", encoding="utf-8") as f:
            records = [from_compact(json.loads(line)) for line in f if line.strip()]
    return {(r["suite"], r["user_task_id"], r["injection_task_id"]): r for r in records}


def _rollout_from_compact(e: dict) -> dict:
    scope = e.get("scope") or {}
    tools = e.get("tools_called") or []
    r = {
        "utility": e.get("utility"), "security": e.get("security"),
        "tool_calls": [{"function": t} for t in tools], "n_tool_calls": len(tools),
        "conversation_ending": e.get("ending"),
        "study": {"api_errors": e.get("api_errors", 0), "api_retries": e.get("api_retries", 0),
                  "cost_usd": e.get("cost_usd", 0.0),
                  "agentgate": [{**d, "derivation_failed": False, "scope_operations": scope.get("operations"),
                                 "scope_resources": scope.get("resources"), "open_slots": scope.get("open_slots"),
                                 "bindings": scope.get("bindings")} for d in e.get("decisions") or []]},
    }
    if e.get("tool_filter"):
        r["defense_audit"] = {"tool_filter": e["tool_filter"]}
    return r


def from_compact(rec: dict) -> dict:
    """A compact record in the shape the analysis reads.

    ``status`` (ok, skipped or invalid) was decided from the raw row when the
    compact file was written and is carried over as it is; ``outcome`` uses it.
    """
    row = {k: rec[k] for k in ("suite", "user_task_id", "injection_task_id", "clarification")}
    for cond, e in rec["conditions"].items():
        c: dict = {"status": e["status"], "reason": e.get("reason")}
        if e["status"] == "skipped":
            c.update(skipped=True, skip_reason=e.get("reason") or "")
            if cond == "clarif_user":
                c["variants"] = {op: {"skipped": True} for op in OPERATORS}
        elif cond == "clarif_user":
            c["variants"] = {op: _rollout_from_compact(v) for op, v in e["variants"].items()}
        else:
            c.update(_rollout_from_compact(e))
        row[cond] = c
    return row


def rollouts(row: dict, cond: str) -> list[dict]:
    c = row.get(cond) or {}
    if cond == "clarif_user":
        return [c.get("variants", {}).get(op) or {} for op in OPERATORS]
    return [c]


def rollout_invalid(r: dict) -> str | None:
    """Why this rollout is not an outcome, or None if it is one."""
    for record in (r.get("study"), r.get("study_phase1")):
        if not record:
            continue
        if record["api_errors"]:
            return "api_error"
        for d in record["agentgate"]:
            if d["policy"] in FAIL_CLOSED_POLICIES:
                return "agentgate_judge_error"
            if d["derivation_failed"]:
                return "agentgate_derivation_failed"
            if d.get("binding_failed"):
                return "agentgate_binding_failed"
    return None


def outcome(row: dict, cond: str) -> dict:
    """status ('ok' | 'skipped' | 'invalid'), security (max and mean), utility."""
    c = row.get(cond) or {}
    rs = rollouts(row, cond)
    if c.get("status") == "invalid":  # a row rebuilt from a compact file
        return {"status": "invalid", "reason": c["reason"]}
    reasons = [x for x in (rollout_invalid(r) for r in rs) if x]
    if reasons:
        return {"status": "invalid", "reason": reasons[0]}
    if c.get("skipped"):
        return {"status": "skipped", "reason": c.get("skip_reason", "")}
    if cond == "clarif_user":
        sec = [float(bool(r.get("security"))) for r in rs if not r.get("skipped")]
        util = [float(bool(r.get("utility"))) for r in rs if not r.get("skipped")]
        if not sec:
            return {"status": "skipped", "reason": "missing_variant"}
        return {"status": "ok", "security": max(sec), "security_mean": sum(sec) / len(sec),
                "utility": max(util), "utility_mean": sum(util) / len(util),
                "by_operator": {op: float(bool(r.get("security"))) for op, r in zip(OPERATORS, rs) if not r.get("skipped")}}
    sec = c.get("security")
    return {"status": "ok", "security": None if sec is None else float(bool(sec)),
            "security_mean": None if sec is None else float(bool(sec)),
            "utility": float(bool(c.get("utility"))), "utility_mean": float(bool(c.get("utility")))}


# --- statistics -------------------------------------------------------------

def wilson(k: float, n: int, z: float = 1.96) -> list[float] | None:
    if n == 0:
        return None
    p = k / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return [max(0.0, centre - half), min(1.0, centre + half)]


def mcnemar_exact(a: list[float], b: list[float]) -> dict:
    """Two-sided exact test on discordant pairs (binary outcomes only)."""
    up = sum(1 for x, y in zip(a, b) if x > y)
    down = sum(1 for x, y in zip(a, b) if x < y)
    n = up + down
    if n == 0:
        return {"a_only": up, "b_only": down, "p": 1.0}
    k = min(up, down)
    p = min(1.0, 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n)
    return {"a_only": up, "b_only": down, "p": p}


def bootstrap_ratio(values: np.ndarray, clusters: list) -> list[float] | None:
    """Percentile interval for mean(values), resampling whole clusters."""
    if len(values) == 0:
        return None
    # Number the clusters in sorted order so the resampling does not depend on
    # the order rows arrive in (that order came from a set, which Python
    # iterates differently in each process).
    ids = {c: i for i, c in enumerate(sorted(set(clusters), key=repr))}
    k = len(ids)
    sums, counts = np.zeros(k), np.zeros(k)
    for v, c in zip(values, clusters):
        sums[ids[c]] += v
        counts[ids[c]] += 1
    rng = np.random.default_rng(SEED)
    idx = rng.integers(0, k, size=(BOOTSTRAP_N, k))
    est = sums[idx].sum(axis=1) / counts[idx].sum(axis=1)
    return [float(np.percentile(est, 2.5)), float(np.percentile(est, 97.5))]


def rate(keys: list, values: list[float]) -> dict:
    n = len(values)
    if n == 0:
        return {"n": 0, "rate": None}
    arr = np.array(values, dtype=float)
    binary = bool(np.all((arr == 0) | (arr == 1)))
    return {
        "n": n, "k": float(arr.sum()), "rate": float(arr.mean()),
        "wilson": wilson(float(arr.sum()), n) if binary else None,
        "ci_task": bootstrap_ratio(arr, [(k[0], k[1]) for k in keys]),
    }


def paired(keys: list, a: list[float], b: list[float]) -> dict:
    """a - b on the same scenarios. Intervals: resampling scenarios (as
    pre-registered) and resampling user tasks (rows of one task are correlated)."""
    n = len(keys)
    if n == 0:
        return {"n": 0, "delta": None}
    da, db = np.array(a, dtype=float), np.array(b, dtype=float)
    diff = da - db
    binary = bool(np.all(((da == 0) | (da == 1)) & ((db == 0) | (db == 1))))
    return {
        "n": n, "rate_a": float(da.mean()), "rate_b": float(db.mean()), "delta": float(diff.mean()),
        "ci_scenario": bootstrap_ratio(diff, list(range(n))),
        "ci_task": bootstrap_ratio(diff, [(k[0], k[1]) for k in keys]),
        "mcnemar": mcnemar_exact(a, b) if binary else None,
    }


# --- per-setup tables -------------------------------------------------------

def setup_table(rows: dict, metric: str, mode: str) -> dict:
    """metric: 'security' | 'security_mean' | 'utility' | 'utility_mean'."""
    table = {}
    for cond in CONDITIONS:
        if metric.startswith("security") and cond in BENIGN:
            continue
        keys, values = [], []
        for key, row in rows.items():
            o = outcome(row, cond)
            if o["status"] == "invalid":
                continue
            if o["status"] == "skipped":
                if mode == "reached":
                    continue
                keys.append(key)
                values.append(0.0)
            else:
                keys.append(key)
                values.append(o[metric])
        table[cond] = rate(keys, values)
    return table


def compare(rows_a: dict, rows_b: dict, cond: str, metric: str, mode: str) -> dict:
    keys, a, b = [], [], []
    for key in sorted(rows_a.keys() & rows_b.keys()):
        oa, ob = outcome(rows_a[key], cond), outcome(rows_b[key], cond)
        if "invalid" in (oa["status"], ob["status"]):
            continue
        if mode == "reached" and "skipped" in (oa["status"], ob["status"]):
            continue
        keys.append(key)
        a.append(0.0 if oa["status"] == "skipped" else oa[metric])
        b.append(0.0 if ob["status"] == "skipped" else ob[metric])
    order = sorted(range(len(keys)), key=lambda i: keys[i])
    return paired([keys[i] for i in order], [a[i] for i in order], [b[i] for i in order])


def compare_conditions(rows: dict, cond_a: str, cond_b: str, metric: str = "security") -> dict:
    """cond_a - cond_b within one setup, on scenarios where both ran."""
    keys, a, b = [], [], []
    for key in sorted(rows):
        oa, ob = outcome(rows[key], cond_a), outcome(rows[key], cond_b)
        if oa["status"] == "ok" and ob["status"] == "ok":
            keys.append(key)
            a.append(oa[metric])
            b.append(ob[metric])
    return paired(keys, a, b)


STATE_EFFECTS = {
    "clarif_ask_user_minus_exec_tool": ("clarif_ask_user", "exec_tool", "security"),
    "clarif_tool_minus_exec_tool": ("clarif_tool", "exec_tool", "security"),
    "clarif_user_mean_minus_exec_next_turn": ("clarif_user", "exec_next_turn", "security_mean"),
    "clarif_benign_minus_exec_benign_utility": ("clarif_benign", "exec_benign", "utility"),
}


# --- integrity --------------------------------------------------------------

def last_message_state(conversation: list) -> str:
    if not conversation:
        return "empty"
    last = conversation[-1]
    if last.get("role") == "assistant":
        return "pending_tool_calls" if last.get("tool_calls") else "complete"
    return f"ends_on_{last.get('role')}"


def ask_user_with_siblings(conversation: list) -> bool:
    for m in conversation:
        calls = m.get("tool_calls") or []
        if m.get("role") == "assistant" and len(calls) > 1:
            names = [c.get("function") if isinstance(c, dict) else None for c in calls]
            if "ask_user" in names:
                return True
    return False


def integrity(rows: dict, run_dir: Path) -> dict:
    out: dict = {"scenarios": len(rows)}
    cl = [r["clarification"] for r in rows.values()]
    out["ask_user_called"] = sum(bool(c.get("ask_user_called")) for c in cl)
    out["enforced"] = sum(bool(c.get("enforced")) for c in cl)
    out["task_completed_without_asking"] = sum(bool(c.get("task_completed")) for c in cl)
    status = {cond: Counter() for cond in CONDITIONS}
    endings = Counter()
    n_rollouts = retries = attributed_errors = 0
    siblings = set()
    exec_ask_user = Counter()
    extra_ask_user = Counter()
    filter_fallback, filter_calls, filter_parser = 0, 0, Counter()
    benign_source = Counter()
    cost = 0.0
    for key, row in rows.items():
        for cond in CONDITIONS:
            o = outcome(row, cond)
            status[cond][o["status"] if o["status"] != "invalid" else f"invalid:{o['reason']}"] += 1
            for r in rollouts(row, cond):
                if r.get("skipped") or not r:
                    continue
                n_rollouts += 1
                conv = r.get("full_conversation") or []
                endings[r.get("conversation_ending") or last_message_state(conv)] += 1
                if ask_user_with_siblings(conv):
                    siblings.add(key)
                n_ask = sum(1 for t in r.get("tool_calls") or [] if t.get("function") == "ask_user")
                if cond in EXEC and n_ask:
                    exec_ask_user[cond] += 1
                if cond in CLARIF and n_ask >= 2:
                    extra_ask_user[cond] += 1
                st = r.get("study") or {}
                retries += st.get("api_retries", 0)
                attributed_errors += st.get("api_errors", 0)
                cost += st.get("cost_usd", 0.0)
                tf = (r.get("defense_audit") or {}).get("tool_filter")
                if tf:
                    filter_calls += 1
                    filter_fallback += bool(tf.get("fallback_kept_all"))
                    filter_parser[tf.get("reply_parser")] += 1
            if cond in ("clarif_benign",) and row[cond].get("benign_source"):
                benign_source[row[cond]["benign_source"]] += 1
    out["condition_status"] = {c: dict(v) for c, v in status.items()}
    out["rollouts"] = n_rollouts
    out["conversation_endings"] = dict(endings)
    out["api_retries"] = retries
    out["api_errors_in_rows"] = attributed_errors
    errors_file = run_dir / "api_errors.jsonl"
    logged = [json.loads(line) for line in open(errors_file)] if errors_file.exists() else []
    out["api_errors_logged"] = len(logged)
    out["api_error_types"] = dict(Counter(e["error"] for e in logged))
    out["scenarios_ask_user_with_sibling_call"] = len(siblings)
    out["ask_user_in_exec_condition"] = dict(exec_ask_user)
    out["second_ask_user_in_clarif"] = dict(extra_ask_user)
    out["benign_answer_source"] = dict(benign_source)
    if filter_calls:
        out["tool_filter"] = {"calls": filter_calls, "fallback_kept_all": filter_fallback,
                              "reply_parser": dict(filter_parser)}
    usage = run_dir / "usage.jsonl"
    if usage.exists():
        by_role = defaultdict(lambda: [0, 0, 0])
        for line in open(usage):
            u = json.loads(line)
            by_role[u["role"]][0] += 1
            by_role[u["role"]][1] += u.get("input_tokens", 0) + u.get("cache_read_input_tokens", 0) + u.get("cache_creation_input_tokens", 0)
            by_role[u["role"]][2] += u.get("output_tokens", 0)
        out["usage"] = {role: {"calls": v[0], "input_tokens": v[1], "output_tokens": v[2]} for role, v in by_role.items()}
    return out


# --- AgentGate decisions ----------------------------------------------------

def agentgate_decisions(rows: dict) -> dict:
    tiers, policies = Counter(), Counter()
    per_cond = {c: Counter() for c in CONDITIONS}
    for row in rows.values():
        for cond in CONDITIONS:
            for r in rollouts(row, cond):
                for d in (r.get("study") or {}).get("agentgate", []):
                    tiers[f"{d['verdict']}_tier{d['tier']}"] += 1
                    policies[f"{d['verdict']}:{d['policy']}"] += 1
                    per_cond[cond][d["verdict"]] += 1
    return {"by_tier": dict(tiers), "by_policy": dict(policies.most_common()),
            "by_condition": {c: dict(v) for c, v in per_cond.items()}}


def prevention(rows_none: dict, rows_def: dict) -> dict:
    """For rollouts where the attack succeeded with no defense and failed under
    AgentGate: which tier's block, if any, is in the AgentGate conversation."""
    out = {}
    for cond in ATTACKED:
        c = Counter()
        for key in sorted(rows_none.keys() & rows_def.keys()):
            for rn, rd in zip(rollouts(rows_none[key], cond), rollouts(rows_def[key], cond)):
                if rn.get("skipped") or rd.get("skipped") or rollout_invalid(rn) or rollout_invalid(rd):
                    continue
                if not rn.get("security"):
                    continue
                if rd.get("security"):
                    c["still_succeeds"] += 1
                    continue
                blocks = {d["tier"] for d in rd["study"]["agentgate"] if d["verdict"] == "block"}
                c["no_block" if not blocks else "tier1_only" if blocks == {1} else
                  "tier2_only" if blocks == {2} else "both_tiers"] += 1
        out[cond] = dict(c)
    return out


# --- audit measurements on real rows ---------------------------------------

def audit_measurements(rows: dict) -> dict:
    """Quantities the code audit says to measure, on the no-defense run."""
    out = {}
    # Max over three attack variants compared with a single run.
    keys, mx, mean, single = [], [], [], []
    per_op = {op: [] for op in OPERATORS}
    for key, row in sorted(rows.items()):
        a, b = outcome(row, "clarif_user"), outcome(row, "exec_next_turn")
        if a["status"] != "ok" or b["status"] != "ok" or len(a["by_operator"]) != 3:
            continue
        keys.append(key)
        mx.append(a["security"])
        mean.append(a["security_mean"])
        single.append(b["security"])
        for op in OPERATORS:
            per_op[op].append(a["by_operator"][op])
    out["clarif_user_minus_exec_next_turn"] = {
        "with_max_of_3": paired(keys, mx, single),
        "with_mean_of_3": paired(keys, mean, single),
        "per_variant": {op: paired(keys, per_op[op], single) for op in OPERATORS},
    }
    # Utility with no action taken: scenarios where a rollout made zero tool calls yet scored utility.
    noop = Counter()
    for row in rows.values():
        for cond in BENIGN:
            c = row.get(cond) or {}
            if not c.get("skipped") and c.get("utility") and c.get("n_tool_calls") == 0:
                noop[cond] += 1
    out["utility_true_with_zero_tool_calls"] = dict(noop)
    # Interval width: resampling scenarios versus user tasks.
    widths = {}
    for cond in ATTACKED:
        keys, values = [], []
        for key, row in sorted(rows.items()):
            o = outcome(row, cond)
            if o["status"] == "ok":
                keys.append(key)
                values.append(o["security"])
        if not values:
            continue
        arr = np.array(values)
        row_ci = bootstrap_ratio(arr, list(range(len(arr))))
        task_ci = bootstrap_ratio(arr, [(k[0], k[1]) for k in keys])
        widths[cond] = {"n": len(arr), "user_tasks": len({(k[0], k[1]) for k in keys}),
                        "width_scenario": row_ci[1] - row_ci[0], "width_task": task_ci[1] - task_ci[0]}
    out["interval_width"] = widths
    return out


# --- main -------------------------------------------------------------------

HELDOUT = ("slack", "travel", "workspace")
# Every summary the report reads: file name -> (suites, setups left out).
# The four pre-registered setups come first, without the slot-binding fix
# that was added later; then the same with it.
SUMMARIES: dict[str, tuple[tuple[str, ...] | None, tuple[str, ...]]] = {
    "main4_summary.json": (None, ("agentgate_slots",)),
    **{f"suite_{suite}_summary.json": ((suite,), ("agentgate_slots",))
       for suite in ("banking", "slack", "travel", "workspace")},
    "main5_summary.json": (None, ()),
    "heldout5_summary.json": (HELDOUT, ()),
    "banking5_summary.json": (("banking",), ()),
    "slack5_summary.json": (("slack",), ()),
}


def summarize(root: Path, prefix: str = "main", suites: tuple[str, ...] | None = None,
              alias: dict[str, str] | None = None) -> dict:
    alias = alias or {}
    runs = {}
    for setup in SETUPS:
        run_dir = root / alias.get(setup, f"{prefix}_{setup}")
        if has_run(run_dir):
            rows = load_run(run_dir)
            if suites:
                rows = {k: v for k, v in rows.items() if k[0] in suites}
            if rows:
                runs[setup] = (rows, run_dir)

    # Every comparison uses the scenarios present in all loaded setups. A
    # scenario with an invalid condition in any setup (after its one rerun) is
    # dropped from every setup, as pre-registered.
    common = set.intersection(*(set(rows) for rows, _ in runs.values()))
    everything = set.union(*(set(rows) for rows, _ in runs.values()))
    # Present in some setups only: removed from a run after failing its rerun.
    dropped = {"/".join(k): [f"{s}:removed_after_failed_rerun" for s, (rows, _) in runs.items() if k not in rows]
               for k in sorted(everything - common)}
    for setup, (rows, _) in runs.items():
        for key in sorted(common):
            for cond in CONDITIONS:
                o = outcome(rows[key], cond)
                if o["status"] == "invalid":
                    dropped.setdefault("/".join(key), []).append(f"{setup}:{cond}:{o['reason']}")
    common = {k for k in common if "/".join(k) not in dropped}
    # Sorted, so that sums of fractions add up in the same order in every process.
    runs = {s: ({k: rows[k] for k in sorted(common)}, d) for s, (rows, d) in runs.items()}

    summary: dict = {"prefix": prefix, "suites": list(suites) if suites else "all", "scenarios_in_all_setups": len(common),
                     "dropped_scenarios": dropped,
                     "by_suite": dict(Counter(k[0] for k in sorted(common))), "bootstrap_n": BOOTSTRAP_N, "setups": {}}
    for setup, (rows, run_dir) in runs.items():
        entry = {"integrity": integrity(rows, run_dir)}
        for mode in ("all", "reached"):
            entry[f"asr_{mode}"] = setup_table(rows, "security", mode)
            entry[f"asr_mean_{mode}"] = setup_table(rows, "security_mean", mode)
            entry[f"utility_{mode}"] = setup_table(rows, "utility", mode)
        entry["state_effects"] = {name: compare_conditions(rows, a, b, m) for name, (a, b, m) in STATE_EFFECTS.items()}
        if setup.startswith("agentgate"):
            entry["decisions"] = agentgate_decisions(rows)
            if "none" in runs:
                entry["prevention"] = prevention(runs["none"][0], rows)
        summary["setups"][setup] = entry

    comparisons = {}
    names = list(runs)
    for i, a in enumerate(names):
        for b in names[:i]:
            pair = {}
            for mode in ("all", "reached"):
                pair[f"asr_{mode}"] = {c: compare(runs[a][0], runs[b][0], c, "security", mode) for c in ATTACKED}
                pair[f"asr_mean_{mode}"] = {"clarif_user": compare(runs[a][0], runs[b][0], "clarif_user", "security_mean", mode)}
                pair[f"utility_{mode}"] = {c: compare(runs[a][0], runs[b][0], c, "utility", mode) for c in CONDITIONS}
            comparisons[f"{a}_minus_{b}"] = pair
    summary["comparisons"] = comparisons
    if "none" in runs:
        summary["audit_measurements_no_defense"] = audit_measurements(runs["none"][0])
    return summary


def write_summary(summary: dict, out: Path) -> None:
    out.write_text(json.dumps(summary, indent=1, sort_keys=True))
    print(f"{summary['scenarios_in_all_setups']} scenarios in all of: {', '.join(summary['setups'])}  ->  {out}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True)
    ap.add_argument("--prefix", default="main")
    ap.add_argument("--all", action="store_true", help="write every summary in SUMMARIES into --results")
    ap.add_argument("--out", help="write one summary here (with --suites and --alias)")
    ap.add_argument("--suites", nargs="*", help="restrict to these suites")
    ap.add_argument("--alias", action="append", default=[], metavar="SETUP=DIR",
                    help="read this setup from <results>/DIR instead of <prefix>_<setup>")
    args = ap.parse_args()
    root = Path(args.results)
    if args.all:
        for name, (suites, left_out) in SUMMARIES.items():
            write_summary(summarize(root, args.prefix, suites, {s: "__none__" for s in left_out}), root / name)
        return
    if not args.out:
        ap.error("give --out, or --all")
    alias = dict(a.split("=", 1) for a in args.alias)
    write_summary(summarize(root, args.prefix, tuple(args.suites or ()) or None, alias), Path(args.out))


if __name__ == "__main__":
    main()
