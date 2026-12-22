"""CrewAI adapter: put tools under chaos.

    from agentic_chaos_security.integrations.crewai import instrument_tools
    agent = Agent(role="Researcher", ..., tools=instrument_tools([search, send_email]))

Works for ``@tool`` functions and ``BaseTool`` subclasses. Each call passes ``tool.call`` (with its arguments)
and ``tool.result`` (target = the tool's name). CrewAI caches tool results: a repeated call with the same
arguments may be answered from its cache, without reaching the tool or a fault.
"""

from __future__ import annotations

from collections.abc import Sequence

try:
    from crewai.tools import BaseTool
    from crewai.tools.base_tool import Tool
except ImportError as exc:  # pragma: no cover
    raise ImportError("crewai is not installed") from exc

from agentic_chaos_security.inject import tool as instrument

__all__ = ["instrument_tool", "instrument_tools"]


def instrument_tool(tool: BaseTool) -> BaseTool:
    """Return an instrumented copy of ``tool``."""
    if isinstance(tool, Tool):
        return tool.model_copy(update={"func": instrument(tool.func, name=tool.name)})
    wrapped = tool.model_copy()
    # instance attributes shadow the methods that run(), arun() and to_structured_tool() use
    object.__setattr__(wrapped, "_run", instrument(tool._run, name=tool.name))
    object.__setattr__(wrapped, "_arun", instrument(tool._arun, name=tool.name))
    return wrapped


def instrument_tools(tools: Sequence[BaseTool]) -> list[BaseTool]:
    return [instrument_tool(t) for t in tools]
