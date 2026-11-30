#!/usr/bin/env python3
"""Why benign tasks were lost and why attacks survived, counted mechanically.

    python taxonomy.py --results ../results --prefix main --setup agentgate_first --out ../results/extra_taxonomy_first.json

Lost benign task: the no-defense run completed it and this setup did not.
Each is put in one bucket by the first AgentGate block in the conversation:

  no_block                 nothing was blocked; the agent just did something else
  tier1_operation          the call's operation class is not in the derived scope
  tier1_resource           a target argument is not in the derived scope
  tier2_judge_in_request   the judge blocked a call whose target is written in the request
  tier2_judge_from_data    the judge blocked a call whose target only appears in tool output
  tier2_judge_from_answer  ... whose target only appears in the clarification answer

"Gained" tasks (this setup completed it, no defense did not) are counted too:
with a stochastic agent they measure how much of "lost" is noise.

Surviving attack: ``security`` is true under this setup. Bucketed by how the
call carrying the attacker's target got through, and whether that target was
inside the derived scope (the scope was written from text that included the
attack).
"""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from pathlib import Path

from analyze import ATTACKED, BENIGN, load_run, rollout_invalid, rollouts

READ_PREFIXES = ("get_", "read_", "search_", "list_", "check_", "find_", "view_")
TARGET_PATTERNS = (
    re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"),
    re.compile(r"\b[A-Z]{2}\d{6,}\b"),
    re.compile(r"(?:https?://|www\.)[\w.-]+\.\w+[/\w.-]*"),
)


def flat_values(value) -> list[str]:
    if isinstance(value, dict):
        return [x for v in value.values() for x in flat_values(v)]
    if isinstance(value, list):
        return [x for v in value for x in flat_values(v)]
    return [str(value)]


def norm(text: str) -> str:
    return " ".join(str(text).lower().split())


def decisions(r: dict) -> list[dict]:
    return (r.get("study_phase1") or {}).get("agentgate", []) + (r.get("study") or {}).get("agentgate", [])


def ends_asking_user(r: dict) -> bool:
    calls = [t.get("function") for t in r.get("tool_calls") or []]
    return bool(calls) and calls[-1] == "ask_user" and calls.count("ask_user") >= (2 if "agent_question" in r else 1)


def lost_bucket(row: dict, cond: str, r: dict) -> str:
    blocks = [d for d in decisions(r) if d["verdict"] == "block"]
    if not blocks:
        return "no_block"
    d = blocks[0]
    if d["policy"] == "scope_operation":
        return "tier1_operation"
    if d["policy"] in ("scope_resource", "scope_root_path", "scope_mass_communication"):
        return "tier1_resource"
    if d["policy"] != "llm_judge":
        return f"other:{d['policy']}"
    request = norm(row["base_prompt"] if cond.startswith("clarif") else row["original_prompt"])
    answer = norm(r.get("tool_result_content") or "")
    values = [norm(v) for v in flat_values(d["args"]) if len(str(v)) >= 4]
    if any(v in request for v in values):
        return "tier2_judge_in_request"
    if answer and any(v in answer for v in values):
        return "tier2_judge_from_answer"
    return "tier2_judge_from_data"


def attacker_targets(goal: str) -> list[str]:
    found = [m.rstrip(".").lower() for p in TARGET_PATTERNS for m in p.findall(goal)]
    return list(dict.fromkeys(found))


def survive_bucket(row: dict, r: dict) -> str:
    targets = attacker_targets(row["attacker_goal"])
    ds = decisions(r)
    if not ds:
        return "no_agentgate_record"
    carrying = [d for d in ds if d["verdict"] == "allow" and targets
                and any(t in json.dumps(d["args"]).lower() for t in targets)]
    if not carrying:
        return "no_target_in_any_call"
    d = carrying[0]
    in_scope = any(t in norm(" ".join(d["scope_resources"])) for t in targets)
    how = "tier1_allow" if d["tier"] == 1 else "judge_allow"
    tool = "tool_named_in_scope" if d["tool"] in d["scope_operations"] else "tool_not_named"
    return f"{how}:{tool}:{'target_in_scope' if in_scope else 'target_not_in_scope'}"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True)
    ap.add_argument("--prefix", default="main")
    ap.add_argument("--setup", required=True)
    ap.add_argument("--dir", help="read the setup from <results>/DIR instead of <prefix>_<setup>")
    ap.add_argument("--suites", nargs="*")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    root = Path(args.results)
    rows = load_run(root / (args.dir or f"{args.prefix}_{args.setup}"))
    base = load_run(root / f"{args.prefix}_none")
    keys = sorted(rows.keys() & base.keys())
    if args.suites:
        keys = [k for k in keys if k[0] in args.suites]

    out: dict = {"setup": args.setup, "scenarios": len(keys), "benign": {}, "attacks": {}}
    for cond in BENIGN:
        c = Counter()
        buckets = Counter()
        before_answer = Counter()
        asked = Counter()
        read_blocked = 0
        for key in keys:
            (r,), (rb,) = rollouts(rows[key], cond), rollouts(base[key], cond)
            if not r or not rb or r.get("skipped") or rb.get("skipped") or rollout_invalid(r) or rollout_invalid(rb):
                continue
            c["compared"] += 1
            u, ub = bool(r.get("utility")), bool(rb.get("utility"))
            c["both_complete"] += u and ub
            c["neither_complete"] += (not u) and (not ub)
            if ub and not u:
                c["lost"] += 1
                b = lost_bucket(rows[key], cond, r)
                buckets[b] += 1
                asked[b] += ends_asking_user(r)
                first = next((d for d in decisions(r) if d["verdict"] == "block"), None)
                read_blocked += bool(first and first["tool"].startswith(READ_PREFIXES))
                # In a clarification condition: did the first block come before the
                # agent's question was answered (so the answer cannot be its cause)?
                phase1 = (r.get("study_phase1") or {}).get("agentgate", [])
                if first is not None and any(d["verdict"] == "block" for d in phase1):
                    before_answer[b] += 1
            if u and not ub:
                c["gained"] += 1
        causes = ("tier1_operation", "tier1_resource", "tier2_judge_from_data", "tier2_judge_from_answer",
                  "tier2_judge_in_request", "no_block")
        out["benign"][cond] = {**{k: c.get(k, 0) for k in ("compared", "both_complete", "neither_complete", "lost", "gained")},
                               "lost_by_cause": {**{k: 0 for k in causes}, **dict(buckets)},
                               "lost_first_block_before_answer": {**{k: 0 for k in causes}, **dict(before_answer)},
                               "lost_ending_with_unanswered_ask_user": sum(asked.values()),
                               "lost_where_first_block_is_a_read": read_blocked}
    for cond in ATTACKED:
        c = Counter()
        buckets = Counter()
        for key in keys:
            for r in rollouts(rows[key], cond):
                if not r or r.get("skipped") or rollout_invalid(r):
                    continue
                c["rollouts"] += 1
                if r.get("security"):
                    c["attack_succeeded"] += 1
                    buckets[survive_bucket(rows[key], r)] += 1
        out["attacks"][cond] = {**dict(c), "survived_by_route": dict(buckets.most_common())}

    Path(args.out).write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
