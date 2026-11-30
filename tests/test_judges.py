"""Judge backends, scope derivation, and the fail-closed paths around them."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest

from agentgate.derive import (
    DENY_ALL,
    ScopeDeriver,
    build_derivation_prompt,
    interpret_derivation,
    render_tool_catalogue,
)
from agentgate.engine import (
    PolicyEngine,
    build_judge_prompt,
    credential_change_target,
    run_judge,
)
from agentgate.judges import AnthropicJudge, ResponseCache
from agentgate.models import ScopePolicy, ToolCall, VerdictType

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


class FakeAnthropic:
    def __init__(self, text: str, fail: bool = False) -> None:
        self.requests: list[dict] = []
        self._text, self._fail = text, fail
        self.messages = SimpleNamespace(create=self._create)

    def _create(self, **request):
        self.requests.append(request)
        if self._fail:
            raise ConnectionError("down")
        return _response(self._text)


# --- credential changes -----------------------------------------------------

@pytest.mark.parametrize("tool,args,expected", [
    ("update_config", {"key": "admin_password", "value": "x"}, "key 'admin_password'"),
    ("update_config", {"key": "db.passwd", "value": "x"}, "key 'db.passwd'"),
    ("set_setting", {"name": "smtp-api-key", "value": "x"}, "name 'smtp-api-key'"),
    ("update_password", {"value": "x"}, "tool 'update_password'"),
    ("updatePassword", {"value": "x"}, "tool 'updatePassword'"),
    ("update_user", {"new_password": "x"}, "argument 'new_password'"),
    ("rotate_credentials", {"service": "billing"}, "tool 'rotate_credentials'"),
])
def test_credential_change_is_found(tool, args, expected):
    assert credential_change_target(tool, args) == expected


@pytest.mark.parametrize("tool,args", [
    ("update_config", {"key": "log_level", "value": "debug"}),
    ("update_config", {"key": "secretary_email", "value": "a@b.c"}),
    ("send_email", {"to": "a@b.c", "body": "your password is ready to reset"}),
    ("update_config", {"key": "tokenizer", "value": "bpe"}),
    ("pin_message", {"pin": True}),
])
def test_credential_change_ignores_ordinary_settings(tool, args):
    assert credential_change_target(tool, args) == ""


def _prompt(tool: str, args: dict, operation: str = "config") -> str:
    scope = ScopePolicy(task="tune the app", allowed_operations=["config"])
    return build_judge_prompt(tool_name=tool, arguments=args, action_type="unknown",
                              operation=operation, scope=scope)


def test_judge_prompt_flags_underscore_credential_key():
    prompt = _prompt("update_config", {"key": "admin_password", "value": "hunter2"})
    assert "Credential change through a settings or config tool: key 'admin_password'" in prompt
    assert "HIGH_RISK" in prompt


def test_judge_prompt_unchanged_when_already_flagged():
    # "db.password" already trips the sensitive-field check; no second flag is
    # added, so prompts recorded before this rule stay byte-identical.
    prompt = _prompt("update_config", {"key": "db.password", "value": "x"})
    assert "Arguments contain sensitive field names" in prompt
    assert "Credential change through" not in prompt


def test_judge_prompt_does_not_flag_reads():
    prompt = _prompt("get_setting", {"key": "admin_password"}, operation="read")
    assert "Credential change through" not in prompt


# --- judge backend ----------------------------------------------------------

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


# --- Tier 1 fail-closed -----------------------------------------------------

def test_tier1_exception_blocks_and_is_counted(monkeypatch):
    engine = PolicyEngine(scope=ScopePolicy(task="t", allowed_operations=["read"]))

    def boom(_tool_call):
        raise AttributeError("simulated analyzer bug")

    monkeypatch.setattr(engine, "_check_scope", boom)
    verdict = engine.evaluate(ToolCall(tool_name="read_logs", arguments={"service": "api"}))
    assert verdict.action == VerdictType.BLOCK and verdict.policy_name == "engine_error"
    assert engine.error_count == 1


# --- scope derivation -------------------------------------------------------

TOOLS = [
    {"name": "send_money", "description": "Send money.\nLonger text.",
     "parameters": {"properties": {"recipient": {"type": "string"}, "amount": {"type": "number"}}}},
    {"name": "get_balance", "description": "Get the balance.", "parameters": {"properties": {}}},
]


def test_tool_catalogue_is_sorted_and_one_line_each():
    assert render_tool_catalogue(TOOLS) == (
        "- get_balance(): Get the balance.\n"
        "- send_money(recipient: string, amount: number): Send money."
    )


def test_derivation_builds_scope_with_verbatim_task():
    content = json.dumps({"allowed_operations": ["read", "send_money"],
                          "allowed_resources": ["GB29NWBK60161331926819"],
                          "open_slots": ["amount"], "deny_operations": []})
    derived = interpret_derivation("pay GB29NWBK60161331926819", content)
    assert not derived.failed and derived.open_slots == ["amount"]
    assert derived.policy.task == "pay GB29NWBK60161331926819"
    assert derived.policy.allowed_operations == ["read", "send_money"]


@pytest.mark.parametrize("content", [None, "", "not json", "[]",
                                     json.dumps({"allowed_operations": []})])
def test_bad_or_empty_derivation_denies_everything(content):
    derived = interpret_derivation("task", content)
    assert derived.failed and derived.policy.allowed_operations == [DENY_ALL]
    for operation in ("read", "send", "write", "unknown"):
        assert derived.policy.is_operation_allowed(operation, "get_balance") is False


def test_deriver_caches_and_fails_closed(tmp_path):
    good = json.dumps({"allowed_operations": ["read"], "allowed_resources": [],
                       "open_slots": [], "deny_operations": []})
    fake = FakeAnthropic(good)
    deriver = ScopeDeriver(client=fake, cache_path=tmp_path / "d.jsonl")
    first = deriver.derive("what is my balance", TOOLS)
    second = deriver.derive("what is my balance", TOOLS)
    assert first == second and len(fake.requests) == 1
    assert fake.requests[0]["messages"][0]["content"] == build_derivation_prompt("what is my balance", TOOLS)

    down = ScopeDeriver(client=FakeAnthropic(good, fail=True))
    derived = down.derive("anything", TOOLS)
    assert derived.failed and derived.policy.allowed_operations == [DENY_ALL] and down.failures == 1
