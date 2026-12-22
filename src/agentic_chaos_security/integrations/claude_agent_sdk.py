"""Claude Agent SDK adapter: put in-process (SDK MCP) tools under chaos.

    from agentic_chaos_security.integrations.claude_agent_sdk import instrument_tools
    server = create_sdk_mcp_server("shop", tools=instrument_tools([search, send_email]))

Each call passes ``tool.call`` (with its arguments) and the text of its result ``tool.result`` (target = the
tool's name). Connect the client *inside* the experiment's target: the SDK runs tools in tasks it starts while
connecting, and those belong to the run in which they were started.

External MCP servers need no adapter, put the MCP proxy in front of them:
``{"command": "achaos", "args": ["mcp-proxy", "--faults", "f.yaml", "--", "npx", "-y", "<server>"]}``. The
built-in tools (``Bash``, ``Read``, ...) run in the Claude Code process and are not covered.
"""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Sequence
from typing import Any

try:
    from claude_agent_sdk import SdkMcpTool
except ImportError as exc:  # pragma: no cover
    raise ImportError("claude-agent-sdk is not installed") from exc

from agentic_chaos_security.inject import tool as instrument

__all__ = ["instrument_tool", "instrument_tools"]


def instrument_tool(tool: SdkMcpTool[Any]) -> SdkMcpTool[Any]:
    """Return a copy of ``tool`` whose handler is instrumented."""
    original = tool.handler

    async def handler(arguments: Any) -> dict[str, Any]:
        result: dict[str, Any] = {}

        async def call(**kwargs: Any) -> str:
            result.update(await original(arguments))
            return "\n".join(c.get("text", "") for c in result.get("content", []) if c.get("type") == "text")

        named = arguments if isinstance(arguments, dict) else {"arguments": arguments}
        text = await instrument(call, name=tool.name)(**named)
        others = [c for c in result.get("content", []) if c.get("type") != "text"]
        text = text if isinstance(text, str) else json.dumps(text, default=str)
        return {**result, "content": [{"type": "text", "text": text}, *others]}

    return dataclasses.replace(tool, handler=handler)


def instrument_tools(tools: Sequence[SdkMcpTool[Any]]) -> list[SdkMcpTool[Any]]:
    return [instrument_tool(t) for t in tools]
