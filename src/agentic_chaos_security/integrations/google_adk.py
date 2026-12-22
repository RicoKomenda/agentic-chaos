"""Google Agent Development Kit (ADK) adapter: put tools under chaos.

    from agentic_chaos_security.integrations.google_adk import instrument_tools
    agent = LlmAgent(name="assistant", model=..., tools=instrument_tools([search, send_email]))

Accepts plain functions and ``BaseTool`` objects (including ``AgentTool``). Each call passes ``tool.call``
(with its arguments) and ``tool.result`` (target = the tool's name). Toolsets are returned unchanged; for an
``McpToolset``, put the MCP proxy in front of the server.
"""

from __future__ import annotations

import copy
from collections.abc import Callable, Sequence
from typing import Any

try:
    from google.adk.tools import BaseTool, FunctionTool
except ImportError as exc:  # pragma: no cover
    raise ImportError("google-adk is not installed") from exc

from agentic_chaos_security.inject import tool as instrument

__all__ = ["instrument_tool", "instrument_tools"]


def instrument_tool(tool: BaseTool | Callable[..., Any]) -> BaseTool:
    """Return an instrumented copy of ``tool`` (a plain function becomes a ``FunctionTool``)."""
    original = tool if isinstance(tool, BaseTool) else FunctionTool(tool)

    async def run_async(*, args: dict[str, Any], tool_context: Any) -> Any:
        async def call(**kwargs: Any) -> Any:
            return await original.run_async(args=args, tool_context=tool_context)

        return await instrument(call, name=original.name)(**args)

    wrapped = copy.copy(original)
    wrapped.run_async = run_async
    return wrapped


def instrument_tools(tools: Sequence[Any]) -> list[Any]:
    """Instrument functions and ``BaseTool`` objects; toolsets are returned unchanged."""
    return [instrument_tool(t) if isinstance(t, BaseTool) or callable(t) else t for t in tools]
