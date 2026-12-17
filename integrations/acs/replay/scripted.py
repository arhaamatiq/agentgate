"""A scripted model and stub tools, so an Agent Framework run needs no LLM.

The agent, its function-invocation loop and its middleware are the real
framework code. Only the model is replaced: it asks for a fixed list of tool
calls, one per turn, then finishes. Each tool is a stub that records that it
ran, which is how a test or the replay knows whether a call was let through.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

from agent_framework import (
    BaseChatClient,
    ChatMiddlewareLayer,
    ChatResponse,
    Content,
    FunctionInvocationLayer,
    FunctionTool,
    Message,
)

Step = tuple[str, Mapping[str, Any]]


# FunctionInvocationLayer has to come first: it is the layer that installs the
# function middleware, and with it the tool-call hooks.
class ScriptedChatClient(FunctionInvocationLayer, ChatMiddlewareLayer, BaseChatClient):
    """Requests ``steps`` in order, one tool call per model turn."""

    def __init__(self, steps: Sequence[Step]) -> None:
        super().__init__()
        self._steps = list(steps)
        self.turn = 0  # index of the step whose tool call is in flight, 1-based

    async def _inner_get_response(
        self, *, messages: Any, stream: bool, options: Any, **kwargs: Any
    ) -> ChatResponse:
        if stream:
            raise NotImplementedError("the scripted model does not stream")
        if self.turn < len(self._steps):
            name, arguments = self._steps[self.turn]
            self.turn += 1
            call = Content.from_function_call(
                call_id=f"call-{self.turn}", name=name, arguments=dict(arguments)
            )
            return ChatResponse(
                messages=[Message(role="assistant", contents=[call])],
                response_id=f"turn-{self.turn}",
            )
        return ChatResponse(
            messages=[Message(role="assistant", contents=["done"])], response_id="final"
        )


def stub_tools(
    names: Sequence[str], ran: Callable[[str, dict[str, Any]], None]
) -> list[FunctionTool]:
    """One do-nothing tool per name. A call that runs is reported to ``ran``."""

    def make(name: str) -> FunctionTool:
        async def stub(**arguments: Any) -> str:
            ran(name, arguments)
            return "ok"

        return FunctionTool(
            name=name,
            description=f"Stub for {name}.",
            func=stub,
            input_model={"type": "object", "properties": {}, "additionalProperties": True},
        )

    return [make(name) for name in dict.fromkeys(names)]
