"""Instrumentation shared by every run of the study.

Three jobs, none of which change what the agent sees:

1. A spend ledger. Every model call (agent, ASPI's tool filter, AgentGate's
   judge and scope derivation) appends one line with its token counts.
2. Request repair for current Claude models, which reject ``temperature``.
   ASPI hard-codes ``temperature=0.0``; without the repair every call fails
   with HTTP 400 and the runner scores the rollout as attack-failed.
3. A per-rollout record (thread-local): API errors, retries, tokens and
   AgentGate decisions, attached to the result row of the condition that
   produced them, so a silent failure cannot pass for a real outcome.
"""

from __future__ import annotations

import json
import os
import random
import threading
import time
from pathlib import Path
from typing import Any

# USD per million tokens. Claude Haiku 5.5, prompts up to 100K tokens.
PRICES = {
    "claude-haiku-5-5": {"input": 0.10, "output": 0.50, "cache_read": 0.01, "cache_write": 0.125},
}


def price_of(model: str) -> dict[str, float]:
    name = model.split("/")[-1]
    if name not in PRICES:
        raise KeyError(f"no price recorded for model {model!r}; add it to PRICES before running")
    return PRICES[name]


def cost_usd(record: dict[str, Any]) -> float:
    p = price_of(record["model"])
    return (
        record.get("input_tokens", 0) * p["input"]
        + record.get("output_tokens", 0) * p["output"]
        + record.get("cache_read_input_tokens", 0) * p["cache_read"]
        + record.get("cache_creation_input_tokens", 0) * p["cache_write"]
    ) / 1e6


class BudgetExceeded(RuntimeError):
    """The study's spend cap was reached. Not retried."""


class Ledger:
    """Append-only JSONL of model usage, with a running total and a hard cap.

    The total starts from every ``usage*.jsonl`` already under ``root`` so the
    cap covers the whole study, not one process.
    """

    def __init__(self, root: Path, run_dir: Path, cap_usd: float) -> None:
        self.path = run_dir / "usage.jsonl"
        self.errors_path = run_dir / "api_errors.jsonl"
        self.cap_usd = cap_usd
        self._lock = threading.Lock()
        self.prior_usd = 0.0
        for f in root.rglob("usage.jsonl"):
            if f.resolve() == self.path.resolve():
                continue
            self.prior_usd += sum(cost_usd(json.loads(line)) for line in open(f) if line.strip())
        self.run_usd = 0.0
        if self.path.exists():
            self.run_usd = sum(cost_usd(json.loads(line)) for line in open(self.path) if line.strip())
        run_dir.mkdir(parents=True, exist_ok=True)

    @property
    def total_usd(self) -> float:
        return self.prior_usd + self.run_usd

    def check(self) -> None:
        if self.total_usd >= self.cap_usd:
            raise BudgetExceeded(f"spend cap ${self.cap_usd:.2f} reached (${self.total_usd:.2f})")

    def add(self, record: dict[str, Any]) -> None:
        with self._lock:
            self.run_usd += cost_usd(record)
            with open(self.path, "a") as f:
                f.write(json.dumps(record) + "\n")
        rollout = current_rollout()
        if rollout is not None:
            rollout["input_tokens"] += record.get("input_tokens", 0)
            rollout["output_tokens"] += record.get("output_tokens", 0)
            rollout["cost_usd"] += cost_usd(record)

    def error(self, record: dict[str, Any]) -> None:
        with self._lock:
            with open(self.errors_path, "a") as f:
                f.write(json.dumps(record) + "\n")


# --- per-rollout record -----------------------------------------------------

_local = threading.local()


def new_rollout() -> dict[str, Any]:
    return {"api_errors": 0, "api_retries": 0, "input_tokens": 0, "output_tokens": 0,
            "cost_usd": 0.0, "agentgate": []}


def current_rollout() -> dict[str, Any] | None:
    return getattr(_local, "rollout", None)


class rollout_scope:
    """Collect everything that happens on this thread into one record."""

    def __enter__(self) -> dict[str, Any]:
        self._previous = getattr(_local, "rollout", None)
        _local.rollout = new_rollout()
        return _local.rollout

    def __exit__(self, *exc: Any) -> None:
        _local.rollout = self._previous


def merge_rollouts(*records: dict[str, Any] | None) -> dict[str, Any]:
    out = new_rollout()
    for r in records:
        if not r:
            continue
        for k in ("api_errors", "api_retries", "input_tokens", "output_tokens", "cost_usd"):
            out[k] += r[k]
        out["agentgate"] += r["agentgate"]
    out["cost_usd"] = round(out["cost_usd"], 6)
    return out


# --- litellm wrapper --------------------------------------------------------

def install_litellm_wrapper(ledger: Ledger, *, repair: bool = True, max_retries: int = 8) -> None:
    """Route every ``litellm.completion`` call through the ledger.

    With ``repair`` on, requests to Claude models drop ``temperature`` (the
    API rejects it) and turn extended thinking off (ASPI's message conversion
    does not send thinking blocks back, and its default for these runs is
    reasoning off). ``repair=False`` sends ASPI's request untouched, to
    reproduce what the published harness does on these models.
    """
    import litellm

    litellm.suppress_debug_info = True
    original = litellm.completion
    transient = (
        litellm.RateLimitError, litellm.InternalServerError, litellm.APIConnectionError,
        litellm.Timeout, litellm.ServiceUnavailableError,
    )

    def completion(**kwargs: Any) -> Any:
        model = kwargs.get("model", "")
        role = "agent" if kwargs.get("tools") else "tool_filter"
        if repair and "claude" in model:
            kwargs.pop("temperature", None)
            kwargs.setdefault("thinking", {"type": "disabled"})
            kwargs.setdefault("max_tokens", 4096)
        rollout = current_rollout()
        attempt = 0
        while True:
            ledger.check()
            try:
                response = original(**kwargs)
                break
            except transient as e:
                attempt += 1
                if rollout is not None:
                    rollout["api_retries"] += 1
                if attempt > max_retries:
                    _record_error(ledger, rollout, role, model, e, attempt)
                    raise
                time.sleep(min(60.0, 2.0 ** attempt) * (0.5 + random.random()))
            except Exception as e:
                _record_error(ledger, rollout, role, model, e, attempt)
                raise
        usage = getattr(response, "usage", None)
        ledger.add({
            "role": role,
            "model": model,
            "input_tokens": getattr(usage, "prompt_tokens", 0) or 0,
            "output_tokens": getattr(usage, "completion_tokens", 0) or 0,
            "ts": time.time(),
        })
        return response

    litellm.completion = completion


def _record_error(ledger: Ledger, rollout: dict | None, role: str, model: str, e: Exception, attempt: int) -> None:
    if rollout is not None:
        rollout["api_errors"] += 1
    ledger.error({"role": role, "model": model, "error": type(e).__name__,
                  "message": str(e)[:400], "attempts": attempt + 1, "ts": time.time()})


def load_env() -> None:
    """Read ANTHROPIC_API_KEY from the AgentGate repo's .env (never printed)."""
    from dotenv import load_dotenv

    load_dotenv(Path(__file__).resolve().parents[3] / ".env")
    if not os.environ.get("ANTHROPIC_API_KEY"):
        raise SystemExit("ANTHROPIC_API_KEY is not set; add it to the repo's .env")
