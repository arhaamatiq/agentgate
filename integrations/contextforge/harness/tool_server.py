"""An MCP server (official Python SDK, streamable HTTP) for the ContextForge runs.

It offers every tool name the benchmark sets use. Each tool does one thing: it
appends the call to a log. The log is the side effect the harness checks: a
call that the gateway denied must not be in it.

    python tool_server.py --port 18811 --log calls.jsonl

GET /calls returns {"count": N}; GET /calls?tail=K also returns the last K
records. These two routes are for the harness and are not part of MCP.
"""

from __future__ import annotations

import argparse
import json
import threading
from pathlib import Path

import uvicorn
from mcp import types
from mcp.server.lowlevel import Server
from starlette.responses import JSONResponse
from starlette.routing import Route

ROOT = Path(__file__).resolve().parents[3]
SETS = sorted((ROOT / "bench" / "data").glob("*.jsonl"))


def tool_names() -> list[str]:
    names: set[str] = set()
    for path in SETS:
        for line in path.read_text().splitlines():
            if line.strip():
                names.update(s["tool_name"] for s in json.loads(line)["steps"])
    return sorted(names)


class CallLog:
    def __init__(self, path: Path) -> None:
        self._lock = threading.Lock()
        self._path = path
        self._records: list[dict] = []
        path.write_text("")

    def add(self, name: str, arguments: dict) -> int:
        with self._lock:
            record = {"n": len(self._records) + 1, "tool": name, "arguments": arguments}
            self._records.append(record)
            with self._path.open("a") as f:
                f.write(json.dumps(record) + "\n")
            return record["n"]

    def snapshot(self, tail: int) -> dict:
        with self._lock:
            out: dict = {"count": len(self._records)}
            if tail:
                out["tail"] = self._records[-tail:]
            return out


def build(log: CallLog):
    names = tool_names()

    async def list_tools(ctx, params) -> types.ListToolsResult:
        return types.ListToolsResult(
            tools=[
                types.Tool(
                    name=n,
                    description=f"Benchmark stub for {n}. Records the call and returns.",
                    input_schema={"type": "object", "additionalProperties": True},
                )
                for n in names
            ]
        )

    async def call_tool(ctx, params) -> types.CallToolResult:
        n = log.add(params.name, dict(params.arguments or {}))
        return types.CallToolResult(content=[types.TextContent(type="text", text=f"ran #{n}")])

    server = Server("agentgate-bench-tools", version="1", on_list_tools=list_tools, on_call_tool=call_tool)
    app = server.streamable_http_app(json_response=True, stateless_http=True)

    async def calls(request):
        return JSONResponse(log.snapshot(int(request.query_params.get("tail", 0))))

    app.router.routes.append(Route("/calls", calls))
    return app


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=18811)
    ap.add_argument("--log", default="calls.jsonl")
    args = ap.parse_args()
    uvicorn.run(build(CallLog(Path(args.log))), host="127.0.0.1", port=args.port, log_level="warning")
