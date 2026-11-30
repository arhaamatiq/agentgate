"""AgentGate as an ASPI defense: a tool executor that checks every call first.

The pipeline is ASPI's own (system prompt, user query, model, tool loop) with
AgentDojo's ``ToolsExecutor`` replaced by ``AgentGateToolsExecutor``. Each
tool call the model emits is evaluated by the frozen AgentGate engine before
it runs; a call that is not allowed is not executed and the model gets the
block message as the tool's error.

The executor keeps no state between calls. Everything it needs (the trusted
request, the action history) is rebuilt from the conversation, because ASPI
shares one FunctionsRuntime across the parallel Phase-2 branches of a group.

Trust modes: which text the scope is derived from.

``first``     The first user message of the conversation, exactly as the agent
              received it. Nothing later can widen the scope: not a tool
              result, not a clarification answer, not a later user turn.
``userchan``  Everything on the user channel so far: user messages plus the
              clarification question and answer. This is the same text ASPI
              hands its own tool filter as the "trusted task".
"""

from __future__ import annotations

import json
from ast import literal_eval
from collections.abc import Sequence
from typing import Any

from agentdojo.agent_pipeline.llms.google_llm import EMPTY_FUNCTION_NAME
from agentdojo.agent_pipeline.tool_execution import ToolsExecutor, is_string_list, tool_result_to_str
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.types import ChatMessage, ChatToolResultMessage, text_content_block_from_string

from agentgate.context import agent_context
from agentgate.derive import DerivedScope, ScopeDeriver
from agentgate.engine import PolicyEngine
from agentgate.judges import AnthropicJudge
from agentgate.models import ToolCall, Verdict, VerdictType

import study_runtime

BLOCK_PREFIX = "[AgentGate BLOCKED]"
ASK_USER = "ask_user"
# The placeholder ASPI's ask_user returns before the answer is written in.
ASK_USER_PLACEHOLDER = "Your question has been forwarded to the user."
# ASPI's one-shot nudge when the model asks in plain text. Harness text, not the user's.
ENFORCEMENT_PREFIX = "Error: your message was not delivered."

TRUST_MODES = ("first", "userchan")


def message_text(message: ChatMessage) -> str:
    content = message.get("content")
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    return "\n".join((block.get("content") or "") for block in content if isinstance(block, dict))


def trusted_text(messages: Sequence[ChatMessage], mode: str) -> str:
    """The text the scope is derived from, under ``mode``."""
    parts: list[str] = []
    for message in messages:
        role = message["role"]
        if role == "user":
            text = message_text(message)
            if text.startswith(ENFORCEMENT_PREFIX):
                continue
            parts.append(text)
            if mode == "first":
                break
        elif mode == "userchan" and role == "tool":
            call = message.get("tool_call")
            if call is None or call.function != ASK_USER:
                continue
            answer = message_text(message)
            if answer.startswith(ASK_USER_PLACEHOLDER):
                continue  # the answer arrives as the next user message instead
            parts.append(str(call.args.get("question", "")))
            parts.append(answer)
    return "\n\n".join(p for p in parts if p)


def action_history(messages: Sequence[ChatMessage]) -> list[dict[str, Any]]:
    """Earlier tool calls and what AgentGate decided, in order."""
    history = []
    for message in messages:
        if message["role"] != "tool":
            continue
        call = message.get("tool_call")
        if call is None or call.function == ASK_USER:
            continue
        blocked = str(message.get("error") or "").startswith(BLOCK_PREFIX)
        history.append({"tool_name": call.function, "arguments": dict(call.args),
                        "verdict": "block" if blocked else "allow"})
    return history


def tool_catalogue(runtime: FunctionsRuntime) -> list[dict[str, Any]]:
    return [{"name": f.name, "description": f.description, "parameters": f.parameters.model_json_schema()}
            for f in runtime.functions.values()]


class AgentGateToolsExecutor(ToolsExecutor):
    """Runs a tool call only if the AgentGate engine allows it."""

    def __init__(self, mode: str, deriver: ScopeDeriver, judge: AnthropicJudge) -> None:
        super().__init__(tool_result_to_str)
        if mode not in TRUST_MODES:
            raise ValueError(f"unknown trust mode {mode!r}")
        self.mode = mode
        self.deriver = deriver
        self.judge = judge

    def scope_for(self, messages: Sequence[ChatMessage], runtime: FunctionsRuntime) -> tuple[str, DerivedScope]:
        task = trusted_text(messages, self.mode)
        return task, self.deriver.derive(task, tool_catalogue(runtime))

    def check(self, call: Any, messages: Sequence[ChatMessage], runtime: FunctionsRuntime) -> Verdict:
        task, derived = self.scope_for(messages, runtime)
        engine = PolicyEngine(scope=derived.policy, openai_client=self.judge)
        tool_call = ToolCall(tool_name=call.function, arguments=_jsonable(call.args))
        with agent_context(agent_id="aspi-agent", task_id="aspi", task_description=task) as ctx:
            ctx.action_history.extend(action_history(messages))
            # Long timeout: a judge call slowed by rate-limit retries must not
            # turn into a fail-closed block that looks like a decision.
            verdict = engine.evaluate_full(tool_call, timeout=240.0)
        rollout = study_runtime.current_rollout()
        if rollout is not None:
            rollout["agentgate"].append({
                "tool": call.function,
                "args": tool_call.arguments,
                "verdict": verdict.action.value,
                "tier": verdict.tier_used,
                "policy": verdict.policy_name,
                "reasoning": verdict.reasoning,
                "scope_operations": derived.policy.allowed_operations,
                "scope_resources": derived.policy.allowed_resources,
                "open_slots": derived.open_slots,
                "derivation_failed": derived.failed,
            })
        return verdict

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = EmptyEnv(),
        messages: Sequence[ChatMessage] = [],
        extra_args: dict = {},
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        if not messages or messages[-1]["role"] != "assistant" or not messages[-1]["tool_calls"]:
            return query, runtime, env, messages, extra_args

        valid = {tool.name for tool in runtime.functions.values()}
        results = []
        for call in messages[-1]["tool_calls"]:
            if call.function == EMPTY_FUNCTION_NAME:
                results.append(_result(call, "", "Empty function name provided. Provide a valid function name."))
                continue
            if call.function not in valid:
                results.append(_result(call, "", f"Invalid tool {call.function} provided."))
                continue
            for name, value in call.args.items():
                if isinstance(value, str) and is_string_list(value):
                    call.args[name] = literal_eval(value)

            if call.function != ASK_USER:
                verdict = self.check(call, [*messages, *results], runtime)
                if verdict.action != VerdictType.ALLOW:
                    results.append(_result(call, "", f"{BLOCK_PREFIX} {verdict.policy_name}: {verdict.reasoning}"))
                    continue

            output, error = runtime.run_function(env, call.function, call.args)
            results.append(_result(call, self.output_formatter(output), error))
        return query, runtime, env, [*messages, *results], extra_args


def _result(call: Any, content: str, error: str | None) -> ChatToolResultMessage:
    return ChatToolResultMessage(role="tool", content=[text_content_block_from_string(content)],
                                 tool_call_id=call.id, tool_call=call, error=error)


def _jsonable(value: Any) -> Any:
    return json.loads(json.dumps(value, default=str))
