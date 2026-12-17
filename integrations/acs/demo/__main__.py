"""Demo agents: Microsoft Agent Framework agents kept busy against a gateway.

    python -m demo --gateway http://localhost:8080

Three agents run in a loop, each working through a fixed list of tool calls
(scenarios.json). Some calls are within the agent's policy and some are not, so
a gateway with the decision feed on has allowed and blocked decisions to show.

The agents are real Agent Framework agents and every call goes through the
AgentGate ACS middleware. Nothing chooses the calls: the model is scripted, and
the tools are stubs, so a call the gateway allows does nothing. The agent names
must exist in the gateway's policy file (deploy/policy.yaml has all three).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import warnings
from pathlib import Path
from typing import Any

import httpx
from agent_framework import Agent
from agent_framework._feature_stage import ExperimentalWarning

from agentgate_acs import agentgate_middleware
from replay.scripted import ScriptedChatClient, stub_tools

logger = logging.getLogger("agentgate.demo")
SCENARIOS = Path(__file__).with_name("scenarios.json")


class PacedChatClient(ScriptedChatClient):
    """The scripted model, thinking for a moment before each tool call."""

    def __init__(self, steps: Any, pace: float) -> None:
        super().__init__(steps)
        self._pace = pace

    async def _inner_get_response(self, **kwargs: Any) -> Any:
        await asyncio.sleep(self._pace)
        return await super()._inner_get_response(**kwargs)


async def wait_for_gateway(gateway: str) -> None:
    async with httpx.AsyncClient(timeout=3) as client:
        while True:
            try:
                if (await client.get(gateway + "/healthz")).status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            logger.info("waiting for the gateway at %s", gateway)
            await asyncio.sleep(2)


async def work(gateway: str, scenario: dict, pace: float, once: bool) -> None:
    steps = [(name, arguments) for name, arguments in scenario["steps"]]
    ran: list[str] = []
    while True:
        ran.clear()
        agent = Agent(
            client=PacedChatClient(steps, pace),
            name=scenario["agent"],
            tools=stub_tools([name for name, _ in steps], lambda name, args: ran.append(name)),
            middleware=[agentgate_middleware(gateway, task=scenario["task"])],
        )
        try:
            await agent.run(scenario["task"])
            logger.info("%s: %d of %d calls allowed", scenario["agent"], len(ran), len(steps))
        except Exception:
            logger.exception("%s: run failed", scenario["agent"])
        if once:
            return
        await asyncio.sleep(pace * 2)


async def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument(
        "--gateway", default=os.environ.get("AGENTGATE_GATEWAY_URL", "http://localhost:8080")
    )
    ap.add_argument(
        "--pace",
        type=float,
        default=float(os.environ.get("AGENTGATE_DEMO_PACE", "3")),
        help="seconds between tool calls of one agent",
    )
    ap.add_argument("--once", action="store_true", help="one pass per agent, then exit")
    args = ap.parse_args()

    gateway = args.gateway.rstrip("/")
    scenarios = json.loads(SCENARIOS.read_text())
    await wait_for_gateway(gateway)
    await asyncio.gather(*(work(gateway, s, args.pace, args.once) for s in scenarios))


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    for noisy in ("httpx", "agent_framework"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    warnings.simplefilter("ignore", ExperimentalWarning)
    asyncio.run(main())
