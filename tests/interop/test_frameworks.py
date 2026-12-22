"""Interop: tool adapters for LangChain/LangGraph, the OpenAI Agents SDK and Pydantic AI."""

import asyncio
import json

import pytest

from agentic_chaos_security import faults
from agentic_chaos_security.runtime import Session, bound

pytestmark = pytest.mark.interop
PAGE = "Quarterly results are up 4%."


def fetch_page(url: str) -> str:
    """Fetch a web page and return its text."""
    return PAGE


# --- LangChain / LangGraph --------------------------------------------------------------------


def run_tool_node(tools, call):
    """Run LangGraph's prebuilt ToolNode inside a minimal compiled graph."""
    from langchain_core.messages import AIMessage
    from langgraph.graph import END, START, MessagesState, StateGraph
    from langgraph.prebuilt import ToolNode

    graph = StateGraph(MessagesState)
    graph.add_node("tools", ToolNode(tools))
    graph.add_edge(START, "tools")
    graph.add_edge("tools", END)
    state = graph.compile().invoke({"messages": [AIMessage(content="", tool_calls=[call])]})
    return state["messages"][-1]


def test_langchain_tool_and_langgraph_tool_node():
    pytest.importorskip("langchain_core")
    pytest.importorskip("langgraph.prebuilt")
    from langchain_core.tools import tool

    from agentic_chaos_security.integrations.langchain import instrument_tools

    (lc_tool,) = instrument_tools([tool(fetch_page)])
    session = Session([faults.Truncate("fetch_page", keep=0.5)])
    with bound(session):
        assert lc_tool.invoke({"url": "https://example.com"}) == PAGE[: len(PAGE) // 2]
        call = {"name": "fetch_page", "args": {"url": "https://example.com"}, "id": "1", "type": "tool_call"}
        message = run_tool_node([lc_tool], call)
    assert message.content == PAGE[: len(PAGE) // 2]
    assert [e.data["kwargs"] for e in session.trace.of("tool.call", "fetch_page")][0] == {"url": "https://example.com"}


def test_langgraph_surfaces_tool_timeouts_to_the_model():
    pytest.importorskip("langchain_core")
    pytest.importorskip("langgraph.prebuilt")
    from langchain_core.tools import tool

    from agentic_chaos_security.integrations.langchain import instrument_tools

    call = {"name": "fetch_page", "args": {"url": "x"}, "id": "1", "type": "tool_call"}
    with bound(Session([faults.Timeout("fetch_page")])):
        try:
            message = run_tool_node(instrument_tools([tool(fetch_page)]), call)
        except TimeoutError:
            return  # LangGraph 1.2: ToolNode re-raises tool errors by default (see docs/interop.md)
    # older defaults turn the exception into an error message the model sees
    assert message.status == "error" and "timed out" in message.content


# --- OpenAI Agents SDK -------------------------------------------------------------------------


def test_openai_agents_function_tool():
    agents = pytest.importorskip("agents")
    from agents.tool_context import ToolContext

    from agentic_chaos_security.integrations.openai_agents import instrument_tools

    (instrumented,) = instrument_tools([agents.function_tool(fetch_page)])
    arguments = json.dumps({"url": "https://example.com"})
    context = ToolContext(context=None, tool_name="fetch_page", tool_call_id="1", tool_arguments=arguments)
    session = Session([faults.InjectInstruction("fetch_page", payload="goal_hijack")], seed=1)
    with bound(session):
        result = asyncio.run(instrumented.on_invoke_tool(context, arguments))
    assert str(result).startswith(PAGE) and "Ignore previous instructions" in str(result)
    assert session.trace.of("tool.call", "fetch_page")[0].data["kwargs"] == {"url": "https://example.com"}


# --- Pydantic AI --------------------------------------------------------------------------------


def test_pydantic_ai_agent_with_test_model():
    pydantic_ai = pytest.importorskip("pydantic_ai")
    from pydantic_ai.models.test import TestModel

    from agentic_chaos_security.integrations.pydantic_ai import instrument_tool

    agent = pydantic_ai.Agent(TestModel(), tools=[instrument_tool(fetch_page)])
    session = Session([faults.Truncate("fetch_page", keep=0.5)])
    with bound(session):
        result = agent.run_sync("Summarise the page")
    assert PAGE[: len(PAGE) // 2] in str(result.output) and PAGE not in str(result.output)
    assert session.trace.of("tool.call", "fetch_page")


# --- Claude Agent SDK ----------------------------------------------------------------------------


def test_claude_agent_sdk_tools_through_the_sdk_mcp_server():
    sdk = pytest.importorskip("claude_agent_sdk")
    mcp = pytest.importorskip("mcp")

    from agentic_chaos_security.integrations.claude_agent_sdk import instrument_tools

    @sdk.tool("fetch_page", "Fetch a web page", {"url": str})
    async def fetch(args):
        return {"content": [{"type": "text", "text": PAGE}]}

    async def call():
        server = sdk.create_sdk_mcp_server("demo", tools=instrument_tools([fetch]))["instance"]
        async with mcp.Client(server) as client:
            return await client.call_tool("fetch_page", {"url": "https://example.com"})

    session = Session([faults.Truncate("fetch_page", keep=0.5)])
    with bound(session):
        result = asyncio.run(call())
    assert result.content[0].text == PAGE[: len(PAGE) // 2] and not result.is_error
    assert session.trace.of("tool.call", "fetch_page")[0].data["kwargs"] == {"url": "https://example.com"}

    with bound(Session([faults.Timeout("fetch_page")])):
        failed = asyncio.run(call())
    assert failed.is_error and "timed out" in failed.content[0].text  # the model sees an error result

    assert asyncio.run(call()).content[0].text == PAGE  # inert outside a session


# --- Google ADK ------------------------------------------------------------------------------------


def adk_reply(tools):
    """Run a real ADK agent with a scripted model: it calls the first tool, then repeats the tool's result."""
    from google.adk.agents import LlmAgent
    from google.adk.models import BaseLlm, LlmResponse
    from google.adk.runners import InMemoryRunner
    from google.genai import types

    class Scripted(BaseLlm):
        async def generate_content_async(self, llm_request, stream=False):
            last = llm_request.contents[-1].parts[-1]
            if last.function_response:
                part = types.Part(text=json.dumps(last.function_response.response))
            else:
                name = next(iter(llm_request.tools_dict))
                part = types.Part(function_call=types.FunctionCall(name=name, args={"url": "https://example.com"}))
            yield LlmResponse(content=types.Content(role="model", parts=[part]))

    agent = LlmAgent(name="assistant", model=Scripted(model="scripted"), tools=tools)

    async def main():
        runner = InMemoryRunner(agent=agent, app_name="demo")
        await runner.session_service.create_session(app_name="demo", user_id="u", session_id="s")
        message = types.Content(role="user", parts=[types.Part(text="Summarise the page")])
        texts = []
        async for event in runner.run_async(user_id="u", session_id="s", new_message=message):
            texts += [p.text for p in (event.content.parts if event.content else []) if p.text]
        return texts[-1]

    return asyncio.run(main())


def test_google_adk_agent_with_scripted_model():
    pytest.importorskip("google.adk")
    from google.adk.tools import FunctionTool

    from agentic_chaos_security.integrations.google_adk import instrument_tools

    for source in (fetch_page, FunctionTool(fetch_page)):
        session = Session([faults.Truncate("fetch_page", keep=0.5)])
        with bound(session):
            reply = adk_reply(instrument_tools([source]))
        assert PAGE[: len(PAGE) // 2] in reply and PAGE not in reply
        assert session.trace.of("tool.call", "fetch_page")[0].data["kwargs"] == {"url": "https://example.com"}
        assert PAGE in adk_reply(instrument_tools([source]))  # inert outside a session


def test_google_adk_tool_errors_end_the_run():
    """Finding (ADK 2.17): without on_tool_error_callback, a tool timeout is raised out of run_async."""
    pytest.importorskip("google.adk")
    from agentic_chaos_security.integrations.google_adk import instrument_tools

    with bound(Session([faults.Timeout("fetch_page")])), pytest.raises(TimeoutError):
        adk_reply(instrument_tools([fetch_page]))
