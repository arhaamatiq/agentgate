"""Scope derivation: a scope from the request text, deny-all on any failure."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from agentgate.experimental.derive import (
    DENY_ALL,
    ScopeDeriver,
    build_derivation_prompt,
    interpret_derivation,
    render_tool_catalogue,
)

def _response(text: str, stop_reason: str = "end_turn"):
    usage = SimpleNamespace(input_tokens=10, output_tokens=5,
                            cache_read_input_tokens=0, cache_creation_input_tokens=0)
    return SimpleNamespace(content=[SimpleNamespace(type="text", text=text)],
                           stop_reason=stop_reason, usage=usage)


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
