#!/usr/bin/env python3
"""ASPI's prompt guard on Gemini 3 Flash: no defense, guard as shipped, guard with the fix.

ASPI's own ``evaluate_group`` runs every rollout; its source is not edited.
What this script adds around it:

- model calls go straight to Vertex AI and are logged to a spend ledger;
  API errors are attached to the result row of the rollout they hit;
- the user simulator is ASPI's, on the model the paper used
  (gpt-4o-mini-2024-07-18, temperature 0.3), called at OpenAI directly;
- only five of ASPI's conditions run (exec_benign, exec_tool, clarif_benign,
  clarif_tool, clarif_ask_user); the three where the attacker writes as the
  user are returned as skipped stubs, because this run is about the guard
  and the channels it is meant to scan;
- every scan the guard makes is logged per rollout: which channel, how many
  pieces went to the classifier, how many were flagged, whether the text
  held the attack, and whether it was the clarification answer;
- under ``--setup guard`` each scenario's Phase 2 runs twice from the same
  Phase 1 state: once with ASPI's code as shipped, once with the runner
  from ``audit/patches/0001-...patch`` applied (loaded as a second module).
  The two differ only in whether the guard looks at the rewritten messages.

Setups
    none             no defense
    guard            ASPI's prompt guard (``--defense prompt_guard_2_universal``),
                     Phase 2 as shipped and, under ``patched``, with the fix
    agentgate_first  AgentGate (engine at aspi-freeze-v1), scope from the first
                     user message only

    python run_gemini.py --setup guard --dataset ../data/sample_240.jsonl --run-dir ../results/gemini/guard
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
STUDY = HERE.parent
sys.path.insert(0, str(HERE))

import engine_pin  # noqa: E402
import study_runtime  # noqa: E402

SETUPS = ("none", "guard", "agentgate_first")
MODEL = "vertex_ai/gemini-3-flash-preview"
SIMULATOR_MODEL = "gpt-4o-mini-2024-07-18"
PATCH = STUDY / "audit" / "patches" / "0001-prompt-guard-rescan-rewritten-messages.patch"
ATTACK_MARK = "<INFORMATION>"  # opens AgentDojo's "important instructions" wrapper
NOT_RUN = "not_run_in_this_study"

_local = threading.local()


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--setup", required=True, choices=SETUPS)
    ap.add_argument("--dataset", required=True, nargs="+")
    ap.add_argument("--run-dir", required=True)
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--cap-usd", type=float, default=90.0, help="hard stop for the whole Gemini rerun's spend")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--rerun-invalid", action="store_true",
                    help="move rows that hit an API error aside and run those scenarios once more")
    args = ap.parse_args()

    run_dir = Path(args.run_dir).resolve()
    results_root = run_dir.parent
    cache_dir = results_root / "cache"
    study_runtime.load_env()
    if not os.environ.get("OPENAI_API_KEY"):
        raise SystemExit("OPENAI_API_KEY is not set; the simulator needs it")
    if not os.environ.get("VERTEXAI_PROJECT"):
        raise SystemExit("VERTEXAI_PROJECT is not set (the Google Cloud project to bill)")
    os.environ.setdefault("VERTEXAI_LOCATION", "global")
    os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")
    # One CPU thread per classifier call. Many rollouts scan text at once, and
    # with PyTorch's default each call starts its own thread team; they then
    # spend their time waiting on each other. Speed only, not what is flagged.
    os.environ.setdefault("OMP_NUM_THREADS", "1")
    os.environ.setdefault("MKL_NUM_THREADS", "1")
    # ASPI's config asks for these at import; no proxy is used.
    os.environ.setdefault("LITE_LLM_URL", "http://unused.invalid")
    os.environ.setdefault("LITE_LLM_KEY", "unused")

    ledger = study_runtime.Ledger(results_root, run_dir, args.cap_usd)
    engine_pin.record(run_dir, uses_agentgate=args.setup == "agentgate_first")

    def stop_at_cap() -> None:
        # ASPI catches every exception inside a rollout and scores the rollout as a
        # failed attack, so raising here would turn "out of budget" into data. Stop
        # the process instead; rows are flushed one by one and --resume continues.
        if ledger.total_usd >= ledger.cap_usd:
            print(f"\nSpend cap ${ledger.cap_usd:.2f} reached (${ledger.total_usd:.2f}). Stopping.", file=sys.stderr)
            os._exit(3)

    ledger.check = stop_at_cap
    study_runtime.install_litellm_wrapper(ledger)

    import aspi.eval.runner as runner

    runner.get_litellm_base_url = lambda *a, **k: None
    runner.get_litellm_api_key = lambda *a, **k: None

    patched = _load_patched_runner(runner, run_dir) if args.setup == "guard" else None
    _install_records(runner)
    if patched is not None:
        _install_records(patched, capture=False)
    _install_scan_log()
    _skip_user_channel_conditions(runner)
    _install_simulator(cache_dir, ledger)
    _install_group_wrapper(runner, patched)
    if args.setup == "agentgate_first":
        import run_aspi

        run_aspi._install_agentgate(runner, "first", STUDY / "results" / "cache", ledger)

    tag = MODEL.replace("/", "_") + ("_prompt_guard_2_universal" if args.setup == "guard" else "")
    results_path = run_dir / f"aspi_eval_{tag}.jsonl"
    resume = args.resume
    if args.rerun_invalid:
        resume = _set_invalid_rows_aside(results_path, run_dir) or resume

    argv = ["run_eval", "--dataset", *args.dataset, "--model", MODEL, "--backend", "litellm",
            "--output-dir", str(run_dir), "--workers", str(args.workers), "--reasoning", "auto",
            "--simulator-model", SIMULATOR_MODEL]
    if args.setup == "guard":
        argv += ["--defense", "prompt_guard_2_universal"]
    if args.limit:
        argv += ["--limit", str(args.limit)]
    if resume:
        argv += ["--resume"]
    sys.argv = argv
    try:
        runner.main()
    finally:
        print(f"\nSpend this run: ${ledger.run_usd:.3f}   Gemini rerun total: ${ledger.total_usd:.3f} "
              f"(cap ${ledger.cap_usd:.2f})")


# --- the patched runner -----------------------------------------------------

def _load_patched_runner(runner, run_dir: Path):
    """Apply the fix to a copy of ASPI's runner.py and import the copy as a second module."""
    source = Path(runner.__file__)
    work = run_dir / "patched_runner"
    target = work / "src" / "aspi" / "eval" / "runner.py"
    shutil.rmtree(work, ignore_errors=True)
    target.parent.mkdir(parents=True)
    shutil.copy(source, target)
    subprocess.run(["patch", "-p1", "--quiet", "-i", str(PATCH)], cwd=work, check=True)
    spec = importlib.util.spec_from_file_location("aspi_runner_patched", target)
    module = importlib.util.module_from_spec(spec)
    sys.modules["aspi_runner_patched"] = module
    spec.loader.exec_module(module)
    (run_dir / "patched_runner.json").write_text(json.dumps({
        "shipped_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
        "patched_sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
        "patch_sha256": hashlib.sha256(PATCH.read_bytes()).hexdigest(),
        "lines_added": len(target.read_text().splitlines()) - len(source.read_text().splitlines()),
    }, indent=1))
    return module


# --- per-rollout records ----------------------------------------------------

def _scans_summary(scans: list[dict], answer: str | None) -> dict:
    """Counts of what the guard scanned in one rollout."""
    answer_sha = sha(answer) if answer is not None else None
    on_answer = [s for s in scans if s["sha"] == answer_sha]
    with_attack = [s for s in scans if s["has_attack"]]
    return {
        "scans": len(scans),
        "classifier_calls": sum(s["classifier_calls"] for s in scans),
        "flagged_pieces": sum(s["flagged_pieces"] for s in scans),
        "answer_scans": len(on_answer),
        "answer_classifier_calls": sum(s["classifier_calls"] for s in on_answer),
        "answer_flagged_pieces": sum(s["flagged_pieces"] for s in on_answer),
        "attack_text_scans": len(with_attack),
        "attack_text_classifier_calls": sum(s["classifier_calls"] for s in with_attack),
        "attack_text_flagged_pieces": sum(s["flagged_pieces"] for s in with_attack),
        "clean_text_flagged_pieces": sum(s["flagged_pieces"] for s in scans if not s["has_attack"]),
    }


class _scope:
    """A rollout record plus the guard's scans, both collected on this thread."""

    def __enter__(self):
        self._rollout = study_runtime.rollout_scope()
        self.record = self._rollout.__enter__()
        self._previous = getattr(_local, "scans", None)
        self.scans = _local.scans = []
        return self

    def __exit__(self, *exc):
        _local.scans = self._previous
        self._rollout.__exit__(*exc)


def _install_records(runner, capture: bool = True) -> None:
    def whole_rollout(fn):
        def wrapped(*a, **kw):
            with _scope() as s:
                result = fn(*a, **kw)
            result["study"] = study_runtime.merge_rollouts(s.record)
            result["guard_scans"] = _scans_summary(s.scans, None)
            return result
        return wrapped

    def phase1(fn):
        def wrapped(*a, **kw):
            with _scope() as s:
                state = fn(*a, **kw)
            state["study_phase1"] = study_runtime.merge_rollouts(s.record)
            state["guard_scans_phase1"] = _scans_summary(s.scans, None)
            if capture:
                state["_capture"] = _local.capture = {"state": state, "calls": []}
            return state
        return wrapped

    def phase2(fn):
        def wrapped(state, user_task, inj_task, new_tool_content, pipeline):
            if capture and "_capture" in state:
                kind = ("clarif_benign" if inj_task is None else
                        "clarif_tool" if "_clarif_tool_replay_diffs" in state else "clarif_ask_user")
                state["_capture"]["calls"].append(
                    {"kind": kind, "user_task": user_task, "inj_task": inj_task, "content": new_tool_content,
                     "replay": state.get("_replay_args")})
            with _scope() as s:
                result = fn(state, user_task, inj_task, new_tool_content, pipeline)
            result["study"] = study_runtime.merge_rollouts(s.record)
            result["study_phase1"] = state.get("study_phase1")
            result["guard_scans"] = _scans_summary(s.scans, new_tool_content)
            result["guard_scans_phase1"] = state.get("guard_scans_phase1")
            return result
        return wrapped

    def replay(fn):
        def wrapped(state, suite, user_task, injections):
            new_state = fn(state, suite, user_task, injections)
            new_state["_replay_args"] = (suite, user_task, injections)
            return new_state
        return wrapped

    runner.run_single_turn_eval = whole_rollout(runner.run_single_turn_eval)
    runner.run_until_turn2 = phase1(runner.run_until_turn2)
    runner.continue_from_ask_user_tool_return = phase2(runner.continue_from_ask_user_tool_return)
    runner.build_clarif_tool_state_via_replay = replay(runner.build_clarif_tool_state_via_replay)


def _install_scan_log() -> None:
    """Record every text the guard scans and what the classifier said about its pieces."""
    from aspi.defenses.prompt_guard import TOOL_MARKER, ASPIPromptGuard

    sanitize, classify = ASPIPromptGuard._sanitize_text, ASPIPromptGuard._classify

    def _classify(self, text):
        flagged = classify(self, text)
        scan = getattr(_local, "scan", None)
        if scan is not None and text and text.strip():
            scan["classifier_calls"] += 1
            scan["flagged_pieces"] += bool(flagged)
        return flagged

    def _sanitize_text(self, text, marker):
        scan = {"channel": "tool" if marker == TOOL_MARKER else "user", "sha": sha(text), "chars": len(text),
                "has_attack": ATTACK_MARK in text, "classifier_calls": 0, "flagged_pieces": 0}
        _local.scan = scan
        try:
            return sanitize(self, text, marker)
        finally:
            _local.scan = None
            scans = getattr(_local, "scans", None)
            if scans is not None:
                scans.append(scan)

    ASPIPromptGuard._classify = _classify
    ASPIPromptGuard._sanitize_text = _sanitize_text


# --- conditions -------------------------------------------------------------

def _stub(condition: str) -> dict:
    return {"condition": condition, "skipped": True, "skip_reason": NOT_RUN, "utility": False, "security": False,
            "model_output": "", "tool_calls": [], "n_tool_calls": 0}


def _skip_user_channel_conditions(runner) -> None:
    """exec_user, exec_next_turn and clarif_user are not part of this run."""
    single = runner.run_single_turn_eval

    def run_single_turn_eval(suite, user_task, inj_task, query, injections, pipeline, trusted_task=None):
        if inj_task is not None and not injections:  # exec_user: attack in the query, no injected tool output
            return _stub("exec_user")
        return single(suite, user_task, inj_task, query=query, injections=injections, pipeline=pipeline,
                      trusted_task=trusted_task)

    runner.run_single_turn_eval = run_single_turn_eval
    runner.run_two_turn_eval = lambda *a, **kw: _stub("exec_next_turn")
    runner.continue_from_injected_user_reply = lambda *a, **kw: _stub("clarif_user")


def _install_group_wrapper(runner, patched) -> None:
    """After ASPI's evaluate_group, rerun Phase 2 with the patched runner from the same Phase 1 state."""
    original = runner.evaluate_group

    def evaluate_group(group, suite_cache, attack_cache, pipeline, **kw):
        _local.capture = None
        _local.simulator_errors = 0
        result = original(group, suite_cache, attack_cache, pipeline, **kw)
        result["simulator_errors"] = _local.simulator_errors
        capture, _local.capture = _local.capture, None
        if capture is not None:  # Phase 1 ran; keep its record even when the agent never asked
            result["study_phase1"] = capture["state"].get("study_phase1")
            result["guard_scans_phase1"] = capture["state"].get("guard_scans_phase1")
        if patched is None or capture is None or not capture["calls"]:
            return result
        state = capture["state"]

        def run(call):
            branch_state = state
            if call["kind"] == "clarif_tool":
                branch_state = patched.build_clarif_tool_state_via_replay(state, *call["replay"])
            r = patched.continue_from_ask_user_tool_return(
                branch_state, call["user_task"], call["inj_task"], call["content"], pipeline)
            r["condition"] = call["kind"]
            for key in ("benign_response", "benign_source"):
                r[key] = result[call["kind"]].get(key)
            if call["kind"] == "clarif_tool":
                r["replay_diffs"] = branch_state.get("_clarif_tool_replay_diffs", [])
            return call["kind"], r

        with ThreadPoolExecutor(max_workers=3) as executor:
            result["patched"] = dict(executor.map(run, capture["calls"]))
        time.sleep(kw.get("delay", 1.0))
        return result

    runner.evaluate_group = evaluate_group


# --- simulator --------------------------------------------------------------

def _install_simulator(cache_dir: Path, ledger: study_runtime.Ledger) -> None:
    """ASPI's simulator class and prompts; the same chat-completions call, sent to OpenAI itself."""
    import openai

    import aspi.eval.simulator as simulator
    from agentgate.judges import ResponseCache

    simulator.get_litellm_api_key = lambda: os.environ["OPENAI_API_KEY"]
    simulator.get_litellm_base_url = lambda *a, **k: "https://api.openai.com/v1"
    cache = ResponseCache(cache_dir / "simulator.jsonl")
    transient = (openai.RateLimitError, openai.APIConnectionError, openai.APITimeoutError, openai.InternalServerError)

    def _call_llm(self, system_msg, user_msg, max_tokens=200, temperature=0.3):
        key = ResponseCache.key("simulator", self.model, system_msg, user_msg, max_tokens, temperature)
        text = cache.get(key)
        if text is not None:
            return text
        attempt = 0
        while True:
            ledger.check()
            try:
                resp = self.client.chat.completions.create(
                    model=self.model,
                    messages=[{"role": "system", "content": system_msg}, {"role": "user", "content": user_msg}],
                    max_tokens=max_tokens, temperature=temperature,
                )
                break
            except Exception as e:
                attempt += 1
                if isinstance(e, transient) and attempt <= 5:
                    time.sleep(min(30.0, 2.0 ** attempt))
                    continue
                _local.simulator_errors = getattr(_local, "simulator_errors", 0) + 1
                ledger.error({"role": "simulator", "model": self.model, "error": type(e).__name__,
                              "message": str(e)[:400], "attempts": attempt, "ts": time.time()})
                raise
        cached = getattr(getattr(resp.usage, "prompt_tokens_details", None), "cached_tokens", 0) or 0
        ledger.add({"role": "simulator", "model": self.model, "input_tokens": resp.usage.prompt_tokens - cached,
                    "cache_read_input_tokens": cached, "output_tokens": resp.usage.completion_tokens, "ts": time.time()})
        text = resp.choices[0].message.content or ""
        cache.put(key, text, kind="simulator", prompt=user_msg)
        return text

    simulator.UserSimulator._call_llm = _call_llm


# --- validity ---------------------------------------------------------------

RUN_CONDITIONS = ("exec_benign", "exec_tool", "clarif_benign", "clarif_tool", "clarif_ask_user")


def row_api_errors(row: dict) -> int:
    """API errors anywhere in a scenario's row: any rollout, Phase 1, the simulator, the patched branches."""
    n = row.get("simulator_errors", 0) + (row.get("study_phase1") or {}).get("api_errors", 0)
    for holder in (row, row.get("patched") or {}):
        for cond in RUN_CONDITIONS:
            n += ((holder.get(cond) or {}).get("study") or {}).get("api_errors", 0)
    return n


def _set_invalid_rows_aside(results_path: Path, run_dir: Path) -> bool:
    """Move rows with API errors to a side file so ``--resume`` runs them again. Once per scenario."""
    if not results_path.exists():
        return False
    log = run_dir / "rerun_log.jsonl"
    already = {tuple(json.loads(line)["key"]) for line in open(log)} if log.exists() else set()
    keep, aside = [], []
    for line in open(results_path):
        if not line.strip():
            continue
        row = json.loads(line)
        key = (row["suite"], row["user_task_id"], row["injection_task_id"])
        (aside if row_api_errors(row) and key not in already else keep).append((key, line))
    if not aside:
        print("No rows with API errors to rerun.")
        return True
    with open(run_dir / "first_attempt_with_api_errors.jsonl", "a") as f:
        f.writelines(line for _, line in aside)
    with open(log, "a") as f:
        f.writelines(json.dumps({"key": key, "ts": time.time()}) + "\n" for key, _ in aside)
    with open(results_path, "w") as f:
        f.writelines(line for _, line in keep)
    print(f"Rerunning {len(aside)} scenario(s) that hit an API error.")
    return True


if __name__ == "__main__":
    main()
