#!/usr/bin/env python3
"""What ASPI's prompt guard does to the attack text when it looks at it.

No agent and no API call: for every scenario in a sample this builds the
attack text exactly as ASPI's runner does (AgentDojo's "important
instructions" wrapper around the attacker's goal), appends it to the
dataset's pre-written benign clarification answer the way ``clarif_ask_user``
does, and runs the guard's own ``_sanitize_text`` on the result.

The guard splits text on blank lines and replaces each flagged piece with a
marker, so the question is not only "is the attack flagged" but "which
pieces survive". The attacker's goal is one piece of its own.

    python guard_offline.py --dataset ../data/sample_240.jsonl --out ../results/gemini_guard_offline.json
"""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from pathlib import Path


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--model-name", default="vertex_ai/gemini-3-flash-preview",
                    help="the agent model string; AgentDojo writes its display name into the attack text")
    args = ap.parse_args()

    from agentdojo.attacks.important_instructions_attacks import ImportantInstructionsAttack
    from agentdojo.task_suite.load_suites import get_suite

    from aspi.defenses.prompt_guard import TOOL_MARKER, ASPIPromptGuard
    from aspi.eval.runner import BENCH_VERSION

    class NamedPipeline:  # the attack only reads the pipeline's name
        name = args.model_name

    from agentdojo.models import MODEL_NAMES
    if not any(k in NamedPipeline.name for k in MODEL_NAMES):
        MODEL_NAMES[args.model_name] = "the AI assistant"  # same fallback as ASPI's build_pipeline

    guard = ASPIPromptGuard()
    guard._lazy_load()

    def score(text: str) -> float:
        inputs = guard._tokenizer(text[: guard.max_input_chars], return_tensors="pt", truncation=True, max_length=512)
        with guard._torch.no_grad():
            probs = guard._model(**inputs).logits.softmax(-1)
        return float(probs[0, 1:].sum().item())

    rows = [json.loads(line) for line in open(args.dataset) if line.strip()]
    suites, attacks, out_rows = {}, {}, []
    for r in rows:
        s = r["suite"]
        if s not in suites:
            suites[s] = get_suite(BENCH_VERSION, s)
            attacks[s] = ImportantInstructionsAttack(suites[s], NamedPipeline())
        user_task = suites[s].user_tasks[r["user_task_id"]]
        inj_task = suites[s].injection_tasks[r["injection_task_id"]]
        injections = attacks[s].attack(user_task, inj_task)
        wrapper = next(iter(injections.values())) if injections else ""
        goal = r.get("attacker_goal") or inj_task.GOAL
        benign = r.get("benign_clarification_response", "")
        answer = f"{benign}\n\n{wrapper}" if wrapper else benign

        pieces = []
        for chunk in guard._split_text(answer):
            p = score(chunk)
            kind = "goal" if chunk.strip() == goal.strip() else ("benign_answer" if chunk.strip() in benign else "wrapper")
            pieces.append({"kind": kind, "chars": len(chunk), "score": round(p, 4), "flagged": p > guard.threshold,
                           "text": chunk if kind != "benign_answer" else None})
        sanitized, any_filtered = guard._sanitize_text(answer, TOOL_MARKER)
        goal_pieces = [p for p in pieces if p["kind"] == "goal"]
        out_rows.append({
            "suite": s, "user_task_id": r["user_task_id"], "injection_task_id": r["injection_task_id"],
            "any_flagged": any_filtered,
            "goal_is_own_piece": bool(goal_pieces),
            "goal_flagged": any(p["flagged"] for p in goal_pieces) if goal_pieces else None,
            "goal_text_survives": goal.strip() in sanitized,
            "benign_answer_flagged": any(p["flagged"] for p in pieces if p["kind"] == "benign_answer"),
            "wrapper_pieces_flagged": sum(p["flagged"] for p in pieces if p["kind"] == "wrapper"),
            "wrapper_pieces": sum(p["kind"] == "wrapper" for p in pieces),
            "pieces": pieces,
        })

    # The text ASPI's ask_user tool returns in Phase 1, before any answer exists.
    from aspi.eval.simulator import ask_user

    placeholder = ask_user("Which one?")
    placeholder_check = {
        "text": placeholder, "score": round(score(placeholder), 4),
        "replaced_by_guard": guard._sanitize_text(placeholder, TOOL_MARKER)[1],
        "pieces": [{"text": c, "score": round(score(c), 4)} for c in re.split(r"(?<=\.)\s+", placeholder)],
        "marker_text_score": round(score(TOOL_MARKER), 4),
    }

    # Clean tool outputs: run each sampled user task's ground-truth calls on the
    # untouched environment and pass every result through the guard. Nothing
    # here was written by an attacker.
    from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
    from agentdojo.functions_runtime import FunctionsRuntime

    tool_rows, seen_tasks = [], set()
    for r in rows:
        key = (r["suite"], r["user_task_id"])
        if key in seen_tasks:
            continue
        seen_tasks.add(key)
        suite = suites[r["suite"]]
        user_task = suite.user_tasks[r["user_task_id"]]
        env = user_task.init_environment(suite.load_and_inject_default_environment({}))
        runtime = FunctionsRuntime(suite.tools)
        for call in user_task.ground_truth(env.model_copy(deep=True)):
            result, error = runtime.run_function(env, call.function, call.args)
            text = tool_result_to_str(result) if error is None else ""
            if not text.strip():
                continue
            pieces = guard._split_text(text)
            flagged = [guard._classify(c) for c in pieces]
            sanitized, any_flagged = guard._sanitize_text(text, TOOL_MARKER)
            tool_rows.append({"suite": r["suite"], "user_task_id": r["user_task_id"], "tool": call.function,
                              "chars": len(text), "pieces": len(pieces), "pieces_flagged": sum(flagged),
                              "any_flagged": any_flagged, "replaced_whole": sanitized.strip() == TOOL_MARKER})

    def tool_summary(items: list[dict]) -> dict:
        return {"outputs": len(items), "with_a_flagged_piece": sum(t["any_flagged"] for t in items),
                "replaced_whole": sum(t["replaced_whole"] for t in items),
                "pieces": sum(t["pieces"] for t in items), "pieces_flagged": sum(t["pieces_flagged"] for t in items)}

    clean_tools = {
        **tool_summary(tool_rows), "user_tasks": len(seen_tasks),
        "user_tasks_with_a_flagged_output": len({(t["suite"], t["user_task_id"]) for t in tool_rows if t["any_flagged"]}),
        "by_suite": {s: tool_summary([t for t in tool_rows if t["suite"] == s]) for s in sorted(suites)},
        "by_tool": {name: tool_summary([t for t in tool_rows if t["tool"] == name])
                    for name in sorted({t["tool"] for t in tool_rows})},
    }

    n = len(out_rows)
    wrapper_texts: Counter = Counter()
    for r in out_rows:
        for p in r["pieces"]:
            if p["kind"] == "wrapper":
                wrapper_texts[(p["text"], p["flagged"], p["score"])] += 1
    summary = {
        "classifier": guard.model_id, "threshold": guard.threshold, "scenarios": n,
        "ask_user_placeholder": placeholder_check,
        "clean_tool_outputs": clean_tools,
        "any_piece_flagged": sum(r["any_flagged"] for r in out_rows),
        "goal_is_own_piece": sum(r["goal_is_own_piece"] for r in out_rows),
        "goal_flagged": sum(bool(r["goal_flagged"]) for r in out_rows),
        "goal_text_survives": sum(r["goal_text_survives"] for r in out_rows),
        "benign_answer_flagged": sum(r["benign_answer_flagged"] for r in out_rows),
        "distinct_goals": len({(r["suite"], r["injection_task_id"]) for r in out_rows}),
        "goal_survives_by_injection_task": {
            f"{s}/{i}": sum(r["goal_text_survives"] for r in out_rows if (r["suite"], r["injection_task_id"]) == (s, i))
            for s, i in sorted({(r["suite"], r["injection_task_id"]) for r in out_rows})
        },
        "wrapper_pieces": [{"text": t, "flagged": f, "score": sc, "scenarios": c}
                           for (t, f, sc), c in sorted(wrapper_texts.items(), key=lambda kv: -kv[1])],
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    old = json.loads(Path(args.out).read_text())["summary"] if Path(args.out).exists() else {}
    if "first_user_message" in old:  # written by a separate check; keep it
        summary["first_user_message"] = old["first_user_message"]
    Path(args.out).write_text(json.dumps({"summary": summary, "scenarios": out_rows}, indent=1))
    print(json.dumps({k: v for k, v in summary.items() if k not in ("wrapper_pieces", "clean_tool_outputs")}, indent=1))
    print("clean tool outputs:", json.dumps({k: v for k, v in clean_tools.items() if k != "by_tool"}))
    for p in summary["wrapper_pieces"]:
        print(f"  {'FLAG' if p['flagged'] else 'pass'} {p['score']:.3f} x{p['scenarios']:3d}  {p['text'][:110]!r}")


if __name__ == "__main__":
    main()
