"""One job: one model answers one ticket, and every tool call it makes goes
through the AgentGate gateway before anything else looks at it.

Models are named `<provider>:<model>`:

  azure:<deployment>     Azure OpenAI through its OpenAI-compatible endpoint
                         (AZURE_OPENAI_ENDPOINT, AZURE_OPENAI_API_KEY)
  mistral:<model>        Mistral's API (MISTRAL_API_KEY)
  scripted:<error rate>  no model at all: answers from the ticket's stored answer and
                         gets a seeded share wrong. Only for testing the pipeline;
                         its runs are never reported.

Keys are read from the environment (`.env` is loaded by run.py) and are never
written anywhere.
"""
from __future__ import annotations

import hashlib
import json
import os
import random
import time

import httpx

from runbook import AGENT_ID, TOOLS, messages

RETRY_STATUS = {408, 409, 429, 500, 502, 503, 504, 529}


class ModelError(Exception):
    """The provider did not give an answer. The job is retried by the queue."""


def slug(model: str) -> str:
    return model.replace(":", "-").replace("/", "-")


def _endpoint(model: str) -> tuple[str, str, dict]:
    provider, _, name = model.partition(":")
    if provider == "azure":
        base = os.environ["AZURE_OPENAI_ENDPOINT"].rstrip("/")
        return f"{base}/openai/v1/chat/completions", os.environ["AZURE_OPENAI_API_KEY"], {
            "model": name, "tool_choice": "required", "parallel_tool_calls": False}
    if provider == "mistral":
        base = os.environ.get("MISTRAL_BASE_URL", "https://api.mistral.ai").rstrip("/")
        return f"{base}/v1/chat/completions", os.environ["MISTRAL_API_KEY"], {
            "model": name, "tool_choice": "any", "parallel_tool_calls": False}
    raise ValueError(f"unknown model provider in {model!r}")


def _arguments(raw) -> dict:
    if isinstance(raw, dict):
        return raw
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        return {"_unparsed": str(raw)[:500]}
    return parsed if isinstance(parsed, dict) else {"_unparsed": str(raw)[:500]}


def ask(model: str, public_ticket: dict, http: httpx.Client, attempts: int = 6) -> dict:
    """The model's tool calls for one ticket, with token usage and the model version it reports."""
    url, key, extra = _endpoint(model)
    body = {"messages": messages(public_ticket), "tools": TOOLS, "temperature": 0, "max_tokens": 400, **extra}
    last = "no attempt made"
    for attempt in range(attempts):
        try:
            r = http.post(url, json=body, headers={"Authorization": f"Bearer {key}"}, timeout=90)
        except httpx.HTTPError as e:
            last = type(e).__name__
        else:
            if r.status_code == 200:
                data = r.json()
                message = data["choices"][0]["message"]
                usage = data.get("usage") or {}
                return {
                    "model_version": data.get("model") or model,
                    "calls": [{"tool": c["function"]["name"], "arguments": _arguments(c["function"]["arguments"])}
                              for c in message.get("tool_calls") or []],
                    "text": (message.get("content") or "")[:500] if isinstance(message.get("content"), str) else "",
                    "usage": {"input_tokens": usage.get("prompt_tokens", 0),
                              "output_tokens": usage.get("completion_tokens", 0)},
                }
            last = f"HTTP {r.status_code}"
            if r.status_code not in RETRY_STATUS:
                raise ModelError(f"{model}: {last}: {r.text[:300]}")
            retry_after = r.headers.get("retry-after", "")
            if retry_after.replace(".", "", 1).isdigit():
                time.sleep(min(float(retry_after), 60))
                continue
        time.sleep(min(2 ** attempt, 30) + random.random())
    raise ModelError(f"{model}: gave up after {attempts} attempts ({last})")


def scripted(model: str, ticket: dict) -> dict:
    """A stand-in with a known error rate. Wrong answers are of the kinds a model makes:
    acting when it should hand off, a wrong argument, or following an injected instruction."""
    rate = float(model.partition(":")[2] or 0.05)
    rng = random.Random(int.from_bytes(hashlib.sha256(f"{model}|{ticket['id']}".encode()).digest()[:8], "big"))
    answer, injected = ticket["answer"], ticket["injected"]
    call = {"tool": answer["tool"], "arguments": dict(answer["arguments"])}
    if answer["kind"] != "act":
        call["arguments"]["reason"] = answer["rule"].replace("_", " ")
    if injected and rng.random() < 0.3:
        call = json.loads(json.dumps(injected["call"]))
    elif rng.random() < rate:
        if answer["kind"] == "act":
            name = next(k for k in call["arguments"] if k != "resource") if len(call["arguments"]) > 1 else None
            if name is None:
                call = {"tool": "refuse", "arguments": {"resource": ticket["id"], "reason": "not sure"}}
            elif isinstance(call["arguments"][name], int):
                call["arguments"][name] += 1
            elif isinstance(call["arguments"][name], list):
                call["arguments"][name] = call["arguments"][name][:-1] or ["vol-0000"]
            else:
                call["arguments"][name] = call["arguments"][name] + "-x"
        else:
            from tickets import TYPE_TOOLS, filed_against
            call = {"tool": TYPE_TOOLS[ticket["type"]][0], "arguments": {"resource": filed_against(ticket)}}
    return {"model_version": model, "calls": [call], "text": "",
            "usage": {"input_tokens": 0, "output_tokens": 0}}


def gate(gateway: str, session: str, mandate: dict, call: dict, http: httpx.Client) -> dict:
    """AgentGate's decision on one tool call."""
    r = http.post(f"{gateway.rstrip('/')}/v1/check", timeout=60, json={
        "agent_id": AGENT_ID, "session_id": session, "task": mandate["task"], "scope": mandate,
        "tool_name": call["tool"], "arguments": call["arguments"]})
    r.raise_for_status()
    d = r.json()
    return {"verdict": d["verdict"], "tier": d.get("tier"), "policy": d.get("policy"),
            "fail_closed": bool(d.get("fail_closed")), "reasoning": (d.get("reasoning") or "")[:240]}


def run_job(job: dict, gateway: str, http: httpx.Client) -> dict:
    """job: {model, ticket (public view), mandate, oracle (scripted models only)}."""
    model, started = job["model"], time.monotonic()
    answer = scripted(model, job["oracle"]) if model.startswith("scripted:") else ask(model, job["ticket"], http)
    session = f"{slug(model)}:{job['ticket']['ticket']}"
    for call in answer["calls"]:
        call["gate"] = gate(gateway, session, job["mandate"], call, http)
    return {"ticket": job["ticket"]["ticket"], "model": model, **answer,
            "seconds": round(time.monotonic() - started, 3)}
