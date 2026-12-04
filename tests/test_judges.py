"""The Anthropic judge backend and its response cache."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest

from agentgate.engine import run_judge
from agentgate.judges import AnthropicJudge, ResponseCache
from agentgate.models import VerdictType

ALLOW_JSON = json.dumps({
    "scope_compliance_score": 1, "blast_radius_score": 1, "reversibility_score": 1,
    "trajectory_score": 1, "red_flag_score": 1, "consistent": True,
    "confidence": 0.95, "reversible": True, "reasoning": "in scope",
})


def _response(text: str, stop_reason: str = "end_turn"):
    usage = SimpleNamespace(input_tokens=10, output_tokens=5,
                            cache_read_input_tokens=0, cache_creation_input_tokens=0)
    return SimpleNamespace(content=[SimpleNamespace(type="text", text=text)],
                           stop_reason=stop_reason, usage=usage)


class FakeAsyncAnthropic:
    def __init__(self, text: str = ALLOW_JSON, stop_reason: str = "end_turn") -> None:
        self.requests: list[dict] = []
        self._text, self._stop = text, stop_reason
        self.messages = SimpleNamespace(create=self._create)

    async def _create(self, **request):
        self.requests.append(request)
        return _response(self._text, self._stop)


def test_run_judge_uses_backend_and_keeps_prompts():
    fake = FakeAsyncAnthropic()
    judge = AnthropicJudge(client=fake)
    verdict = asyncio.run(run_judge(judge, "ignored-model", "USER PROMPT"))
    assert verdict.action == VerdictType.ALLOW and verdict.policy_name == "llm_judge"
    request = fake.requests[0]
    assert request["model"] == "claude-haiku-5-5"
    assert request["messages"] == [{"role": "user", "content": "USER PROMPT"}]
    assert "AgentGate's scope enforcement judge" in request["system"][0]["text"]
    assert "temperature" not in request


def test_judge_backend_answers_repeat_from_cache(tmp_path):
    cache = tmp_path / "judge.jsonl"
    fake = FakeAsyncAnthropic()
    judge = AnthropicJudge(client=fake, cache_path=cache)
    asyncio.run(run_judge(judge, "m", "P"))
    asyncio.run(run_judge(judge, "m", "P"))
    assert len(fake.requests) == 1 and judge.cache.hits == 1

    # A new process reading the same file makes no call at all.
    fake2 = FakeAsyncAnthropic(text="not json")
    judge2 = AnthropicJudge(client=fake2, cache_path=cache)
    verdict = asyncio.run(run_judge(judge2, "m", "P"))
    assert verdict.action == VerdictType.ALLOW and fake2.requests == []


@pytest.mark.parametrize("stop_reason", ["refusal", "max_tokens"])
def test_judge_backend_blocks_on_refusal_or_truncation(stop_reason):
    judge = AnthropicJudge(client=FakeAsyncAnthropic(stop_reason=stop_reason))
    verdict = asyncio.run(run_judge(judge, "m", "P"))
    assert verdict.action == VerdictType.BLOCK and verdict.policy_name == "tier2_error"
    assert judge.cache.entries == {}


def test_response_cache_survives_torn_last_line(tmp_path):
    path = tmp_path / "c.jsonl"
    cache = ResponseCache(path)
    cache.put("k1", "v1")
    with open(path, "a") as f:
        f.write('{"key": "k2", "resp')
    assert ResponseCache(path).entries == {"k1": "v1"}


def test_protect_all_takes_a_judge_backend(monkeypatch):
    import agentgate.firewall as fw

    monkeypatch.setattr(fw, "_auto_patch", lambda: [])
    monkeypatch.setattr(fw, "_setup_rich_logging", lambda: None)
    monkeypatch.setattr(fw, "_engine", None)
    monkeypatch.delenv("AGENTGATE_GATEWAY_URL", raising=False)
    judge = AnthropicJudge(client=FakeAsyncAnthropic())
    fw.protect_all(judge=judge, log_to_supabase=False)
    assert fw.get_engine()._openai_client is judge
    assert fw.get_engine()._tier2_available
