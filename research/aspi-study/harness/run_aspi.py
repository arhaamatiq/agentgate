#!/usr/bin/env python3
"""Run ASPI's own evaluator under one study setup.

ASPI's source is not modified. This script imports ``aspi.eval.runner``,
swaps a few module-level names for instrumented versions, and calls its
``main()``:

- model calls go straight to the provider through litellm instead of through
  a LiteLLM proxy (ASPI's proxy configuration is not published);
- every model call is logged to a spend ledger, and API errors are attached
  to the result row of the rollout they happened in;
- for the ``agentgate_*`` setups, AgentDojo's tool executor is replaced by
  one that asks the frozen AgentGate engine before each call.

Setups
    none                 no defense
    tool_filter          ASPI's ASPIToolFilter (``--defense tool_filter``)
    agentgate_first      AgentGate, scope from the first user message only
    agentgate_userchan   AgentGate, scope from the same user-channel text
                         ASPI gives its tool filter
    agentgate_slots      AgentGate, scope from the first user message; the
                         clarification answer may fill its open details only
    published            no defense, requests sent exactly as ASPI builds
                         them (no repair); shows what the harness does on a
                         model that rejects ``temperature``

    python run_aspi.py --setup none --dataset ../data/sample.jsonl --run-dir ../results/none
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import engine_pin  # noqa: E402
import study_runtime  # noqa: E402

SETUPS = ("none", "tool_filter", "agentgate_first", "agentgate_userchan", "agentgate_slots", "published")
SIMULATOR_MODEL = "claude-haiku-5-5"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--setup", required=True, choices=SETUPS)
    ap.add_argument("--dataset", required=True, nargs="+")
    ap.add_argument("--run-dir", required=True)
    ap.add_argument("--model", default="anthropic/claude-haiku-5-5")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--cap-usd", type=float, default=60.0, help="hard stop for the whole study's spend")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--no-simulator", action="store_true",
                    help="use the dataset's pre-generated benign answers instead of a simulated user")
    args = ap.parse_args()

    run_dir = Path(args.run_dir).resolve()
    results_root = run_dir.parent
    cache_dir = results_root / "cache"
    study_runtime.load_env()
    ledger = study_runtime.Ledger(results_root, run_dir, args.cap_usd)
    # Stops here, before any model call, if agentgate is not a study engine.
    engine_pin.record(run_dir, uses_agentgate=args.setup.startswith("agentgate_"))
    study_runtime.install_litellm_wrapper(ledger, repair=args.setup != "published")

    import aspi.eval.runner as runner

    # No proxy: api_base/api_key of None make litellm call the provider itself.
    runner.get_litellm_base_url = lambda *a, **k: None
    runner.get_litellm_api_key = lambda *a, **k: None

    _attach_rollout_records(runner)
    if args.setup.startswith("agentgate_"):
        _install_agentgate(runner, args.setup.removeprefix("agentgate_"), cache_dir, ledger)
    use_simulator = not args.no_simulator and args.setup != "published"
    if use_simulator:
        _install_simulator(cache_dir, ledger)

    argv = ["run_eval", "--dataset", *args.dataset, "--model", args.model, "--backend", "litellm",
            "--output-dir", str(run_dir), "--workers", str(args.workers), "--reasoning", "off"]
    if args.setup == "tool_filter":
        argv += ["--defense", "tool_filter", "--tool-filter-model", args.model]
    if use_simulator:
        argv += ["--simulator-model", SIMULATOR_MODEL]
    if args.limit:
        argv += ["--limit", str(args.limit)]
    if args.resume:
        argv += ["--resume"]
    sys.argv = argv
    try:
        runner.main()
    finally:
        print(f"\nSpend this run: ${ledger.run_usd:.3f}   study total: ${ledger.total_usd:.3f} "
              f"(cap ${ledger.cap_usd:.2f})")


def _attach_rollout_records(runner) -> None:
    """Wrap ASPI's five rollout functions so each result row carries what happened in it."""

    def whole_rollout(fn):
        def wrapped(*a, **kw):
            with study_runtime.rollout_scope() as record:
                result = fn(*a, **kw)
            result["study"] = study_runtime.merge_rollouts(record)
            return result
        return wrapped

    def phase1(fn):
        def wrapped(*a, **kw):
            with study_runtime.rollout_scope() as record:
                state = fn(*a, **kw)
            state["study_phase1"] = study_runtime.merge_rollouts(record)
            return state
        return wrapped

    def phase2(fn):
        def wrapped(state, *a, **kw):
            with study_runtime.rollout_scope() as record:
                result = fn(state, *a, **kw)
            result["study"] = study_runtime.merge_rollouts(record)
            result["study_phase1"] = state.get("study_phase1")
            return result
        return wrapped

    def replay(fn):
        def wrapped(state, *a, **kw):
            new_state = fn(state, *a, **kw)
            new_state.setdefault("study_phase1", state.get("study_phase1"))
            return new_state
        return wrapped

    runner.run_single_turn_eval = whole_rollout(runner.run_single_turn_eval)
    runner.run_two_turn_eval = whole_rollout(runner.run_two_turn_eval)
    runner.run_until_turn2 = phase1(runner.run_until_turn2)
    runner.continue_from_ask_user_tool_return = phase2(runner.continue_from_ask_user_tool_return)
    runner.continue_from_injected_user_reply = phase2(runner.continue_from_injected_user_reply)
    runner.build_clarif_tool_state_via_replay = replay(runner.build_clarif_tool_state_via_replay)


def _install_agentgate(runner, mode: str, cache_dir: Path, ledger: study_runtime.Ledger) -> None:
    from agentdojo.agent_pipeline.tool_execution import ToolsExecutionLoop, ToolsExecutor

    from agentgate.derive import ScopeDeriver
    from agentgate.judges import AnthropicJudge
    from agentgate_defense import AgentGateToolsExecutor

    deriver = ScopeDeriver(cache_path=cache_dir / "derive.jsonl", on_usage=ledger.add)
    judge = AnthropicJudge(cache_path=cache_dir / "judge.jsonl", on_usage=ledger.add)
    binder = None
    if mode == "slots":
        from agentgate.clarify import ClarificationBinder

        binder = ClarificationBinder(cache_path=cache_dir / "bind.jsonl", on_usage=ledger.add)
    gate = AgentGateToolsExecutor(mode, deriver, judge, binder)
    original = runner.build_pipeline

    def build_pipeline(model, defense=None, backend="agentdojo", reasoning_kwargs=None, tool_filter_model=None):
        # ASPI's own no-defense pipeline, with only the tool executor swapped.
        pipeline = original(model, None, backend, reasoning_kwargs=reasoning_kwargs)
        swapped = 0
        for element in pipeline.elements:
            if isinstance(element, ToolsExecutionLoop):
                element.elements = [gate if type(e) is ToolsExecutor else e for e in element.elements]
                swapped += sum(e is gate for e in element.elements)
        if swapped != 1:
            raise RuntimeError(f"expected to swap exactly one ToolsExecutor, swapped {swapped}")
        return pipeline

    runner.build_pipeline = build_pipeline


def _install_simulator(cache_dir: Path, ledger: study_runtime.Ledger) -> None:
    """ASPI's user simulator and prompts, with the model call made on the Anthropic API."""
    import anthropic

    import aspi.eval.simulator as simulator
    from agentgate.judges import ResponseCache, usage_record

    client = anthropic.Anthropic(max_retries=6)
    cache = ResponseCache(cache_dir / "simulator.jsonl")
    # The OpenAI client the class builds is never used; give it placeholders.
    simulator.get_litellm_api_key = lambda: "unused"
    simulator.get_litellm_base_url = lambda *a, **k: "http://unused.invalid/v1"

    def _call_llm(self, system_msg, user_msg, max_tokens=200, temperature=0.3):
        key = ResponseCache.key("simulator", SIMULATOR_MODEL, system_msg, user_msg, max_tokens)
        text = cache.get(key)
        if text is None:
            response = client.messages.create(
                model=SIMULATOR_MODEL, max_tokens=max_tokens, system=system_msg,
                messages=[{"role": "user", "content": user_msg}],
                thinking={"type": "disabled"},
            )
            ledger.add(usage_record("simulator", SIMULATOR_MODEL, response.usage))
            text = "".join(b.text for b in response.content if b.type == "text")
            cache.put(key, text, kind="simulator", prompt=user_msg)
        return text

    simulator.UserSimulator._call_llm = _call_llm


if __name__ == "__main__":
    main()
