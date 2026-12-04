"""Tier 2 judge backends that are not an OpenAI-compatible client.

``PolicyEngine(openai_client=AnthropicJudge(...))`` runs the judge on the
Anthropic Messages API. The backend receives the engine's system and user
prompt unchanged and returns the judge's JSON as text, which the engine
interprets with the same thresholds as any other judge.

The Claude models this targets take no sampling parameters, so a rerun cannot
be made deterministic by temperature. ``ResponseCache`` does it instead: every
request is keyed by a digest of everything that determines the answer, and a
repeated request is answered from disk.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from pathlib import Path
from typing import Any, Callable

# Fields of the judge's verdict, as _TIER2_SYSTEM_PROMPT asks for them.
JUDGE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "scope_compliance_score": {"type": "integer"},
        "blast_radius_score": {"type": "integer"},
        "reversibility_score": {"type": "integer"},
        "trajectory_score": {"type": "integer"},
        "red_flag_score": {"type": "integer"},
        "consistent": {"type": "boolean"},
        "confidence": {"type": "number"},
        "reversible": {"type": "boolean"},
        "reasoning": {"type": "string"},
    },
    "required": [
        "scope_compliance_score", "blast_radius_score", "reversibility_score",
        "trajectory_score", "red_flag_score", "consistent", "confidence",
        "reversible", "reasoning",
    ],
    "additionalProperties": False,
}

UsageHook = Callable[[dict[str, Any]], None]


class ResponseCache:
    """Append-only JSONL cache of model responses, keyed by request digest.

    Safe to share between threads. Every line is one complete record, so the
    file doubles as the log of what the model was asked and what it answered.
    """

    def __init__(self, path: str | Path | None) -> None:
        self.path = Path(path) if path else None
        self.entries: dict[str, str] = {}
        self.hits = 0
        self.misses = 0
        self._lock = threading.Lock()
        if self.path and self.path.exists():
            with open(self.path) as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError:
                        continue  # a torn last line from an interrupted run
                    self.entries[record["key"]] = record["response"]

    @staticmethod
    def key(*parts: Any) -> str:
        blob = json.dumps(parts, sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()

    def get(self, key: str) -> str | None:
        with self._lock:
            value = self.entries.get(key)
            if value is None:
                self.misses += 1
            else:
                self.hits += 1
            return value

    def put(self, key: str, response: str, **meta: Any) -> None:
        with self._lock:
            self.entries[key] = response
            if self.path:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                record = {"key": key, "response": response, "ts": time.time(), **meta}
                with open(self.path, "a") as f:
                    f.write(json.dumps(record, ensure_ascii=False) + "\n")


def usage_record(role: str, model: str, usage: Any) -> dict[str, Any]:
    """Token counts of one Anthropic response, as a flat dict for a spend ledger."""
    return {
        "role": role,
        "model": model,
        "input_tokens": getattr(usage, "input_tokens", 0) or 0,
        "output_tokens": getattr(usage, "output_tokens", 0) or 0,
        "cache_read_input_tokens": getattr(usage, "cache_read_input_tokens", 0) or 0,
        "cache_creation_input_tokens": getattr(usage, "cache_creation_input_tokens", 0) or 0,
        "ts": time.time(),
    }


class AnthropicJudge:
    """The Tier 2 judge on a Claude model, with a response cache.

    Args:
        model: Claude model id. This backend's model is the one used; the
            engine's ``tier2_model`` applies only to OpenAI-compatible clients.
        effort: ``output_config.effort`` for the judge call.
        cache_path: JSONL file for the response cache. None keeps it in memory.
        client: An ``anthropic.AsyncAnthropic``; created from the environment
            (ANTHROPIC_API_KEY) when omitted.
        on_usage: Called with a ``usage_record`` after every live call.
    """

    def __init__(
        self,
        model: str = "claude-haiku-5-5",
        *,
        effort: str = "medium",
        max_tokens: int = 4000,
        cache_path: str | Path | None = None,
        client: Any | None = None,
        on_usage: UsageHook | None = None,
    ) -> None:
        self.model = model
        self.effort = effort
        self.max_tokens = max_tokens
        self.cache = ResponseCache(cache_path)
        self._client = client
        self._on_usage = on_usage
        self.calls = 0
        self.refusals = 0

    def _get_client(self) -> Any:
        if self._client is None:
            import anthropic

            self._client = anthropic.AsyncAnthropic(max_retries=6)
        return self._client

    async def judge_complete(self, system: str, user: str, model: str | None = None) -> str:
        """Return the judge's JSON verdict as text. Raises on refusal or API error;
        the engine turns any exception into a BLOCK."""
        key = ResponseCache.key("judge", self.model, self.effort, system, user)
        cached = self.cache.get(key)
        if cached is not None:
            return cached

        response = await self._get_client().messages.create(
            model=self.model,
            max_tokens=self.max_tokens,
            system=[{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
            messages=[{"role": "user", "content": user}],
            output_config={
                "effort": self.effort,
                "format": {"type": "json_schema", "schema": JUDGE_SCHEMA},
            },
        )
        self.calls += 1
        if self._on_usage:
            self._on_usage(usage_record("agentgate_judge", self.model, response.usage))
        if response.stop_reason == "refusal":
            self.refusals += 1
            raise RuntimeError("judge model refused the request")
        if response.stop_reason == "max_tokens":
            raise RuntimeError("judge response truncated at max_tokens")
        text = next((b.text for b in response.content if b.type == "text"), "")
        self.cache.put(key, text, kind="judge", model=self.model, effort=self.effort, prompt=user)
        return text
