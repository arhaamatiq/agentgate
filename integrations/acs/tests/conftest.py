"""A fake gateway for the tests: /v1/check answered in-process."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest

GATEWAY = "http://gateway.test"


class FakeGateway:
    """Records every /v1/check body and answers with ``decide(body)``.

    ``decide`` returns the gateway's JSON, or an ``httpx.Response`` to answer
    with something else, or raises to simulate a network failure.
    """

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.headers: list[httpx.Headers] = []
        self.decide: Callable[[dict[str, Any]], Any] = lambda body: allow()

    def _handle(self, request: httpx.Request) -> httpx.Response:
        assert request.method == "POST" and request.url.path == "/v1/check"
        body = json.loads(request.content)
        self.requests.append(body)
        self.headers.append(request.headers)
        answer = self.decide(body)
        return answer if isinstance(answer, httpx.Response) else httpx.Response(200, json=answer)

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self._handle)


def allow(**extra: Any) -> dict[str, Any]:
    return {
        "decision_id": "0193-allow",
        "verdict": "allow",
        "tier": 1,
        "policy": "sql_analysis",
        "severity": "low",
        "reasoning": "Read-only SQL operations: ['SELECT']",
        "fail_closed": False,
        "cached": False,
        "latency_us": 120,
        **extra,
    }


def block(
    policy: str = "scope_resource", reasoning: str = "Recipient is outside the scope", **extra: Any
) -> dict[str, Any]:
    return {
        "decision_id": "0193-block",
        "verdict": "block",
        "tier": 1,
        "policy": policy,
        "severity": "high",
        "reasoning": reasoning,
        "fail_closed": False,
        "cached": False,
        "latency_us": 150,
        **extra,
    }


@pytest.fixture
def gateway() -> FakeGateway:
    return FakeGateway()
