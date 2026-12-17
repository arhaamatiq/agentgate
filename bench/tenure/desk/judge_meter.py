"""The judge service, with a meter on its model calls.

    AGENTGATE_JUDGE_USAGE=/path/usage.jsonl python bench/tenure/desk/judge_meter.py --port 50081

Runs agentgate.judge_service.server unchanged and appends the token usage of
every completion to the file, so a run can report what the judge cost.
"""
from __future__ import annotations

import asyncio
import json
import os

from agentgate.judge_service import server


class _Meter:
    def __init__(self, inner, path: str):
        self._inner, self._path, self._lock = inner, path, asyncio.Lock()
        self.chat = self
        self.completions = self

    async def create(self, **request):
        response = await self._inner.chat.completions.create(**request)
        usage = getattr(response, "usage", None)
        async with self._lock:
            with open(self._path, "a") as f:
                f.write(json.dumps({"model": getattr(response, "model", request.get("model")),
                                    "input_tokens": getattr(usage, "prompt_tokens", 0) or 0,
                                    "output_tokens": getattr(usage, "completion_tokens", 0) or 0}) + "\n")
        return response


_client = server._client


def _metered():
    inner, path = _client(), os.environ.get("AGENTGATE_JUDGE_USAGE")
    return _Meter(inner, path) if inner is not None and path else inner


server._client = _metered

if __name__ == "__main__":
    server.main()
