"""Interop: the CrewAI tool adapter (own dependency group: ``uv sync --group crewai``)."""

import importlib.util
import os

import pytest

if importlib.util.find_spec("crewai"):  # only then: the setting would switch off OpenTelemetry for other tests
    os.environ.setdefault("CREWAI_DISABLE_TELEMETRY", "true")
    os.environ.setdefault("OTEL_SDK_DISABLED", "true")
crewai_tools = pytest.importorskip("crewai.tools")

from agentic_chaos_security import faults  # noqa: E402
from agentic_chaos_security.integrations.crewai import instrument_tools  # noqa: E402
from agentic_chaos_security.runtime import Session, bound  # noqa: E402

pytestmark = pytest.mark.interop
PAGE = "Quarterly results are up 4%."
HALF = PAGE[: len(PAGE) // 2]


@crewai_tools.tool("fetch_page")
def fetch_function(url: str) -> str:
    """Fetch a web page and return its text."""
    return PAGE


class FetchPage(crewai_tools.BaseTool):
    name: str = "fetch_page"
    description: str = "Fetch a web page and return its text."

    def _run(self, url: str) -> str:
        return PAGE


@pytest.fixture(params=["function", "class"])
def tool(request):
    return instrument_tools([fetch_function if request.param == "function" else FetchPage()])[0]


def test_direct_and_structured_calls_are_faulted_once(tool):
    session = Session([faults.Truncate("fetch_page", keep=0.5)])
    with bound(session):
        assert tool.run(url="https://example.com") == HALF
        assert tool.to_structured_tool().invoke({"url": "https://example.com"}) == HALF
    assert len(session.trace.of("tool.call", "fetch_page")) == 2
    assert tool.run(url="https://example.com") == PAGE  # inert outside a session


def test_agent_with_scripted_model(tool):
    from crewai import Agent, BaseLLM, Crew, Task

    seen = []

    class Scripted(BaseLLM):
        def call(self, messages, *args, **kwargs):
            seen.append(str(messages))
            if len(seen) == 1:
                return 'Thought: read it\nAction: fetch_page\nAction Input: {"url": "https://example.com"}'
            return "Thought: I now know the final answer\nFinal Answer: done"

        def supports_function_calling(self):
            return False

    agent = Agent(role="Reader", goal="Read", backstory="Reads", tools=[tool], llm=Scripted(model="scripted"))
    task = Task(description="Read the page", expected_output="done", agent=agent)
    session = Session([faults.Truncate("fetch_page", keep=0.5)])
    with bound(session):
        assert "done" in str(Crew(agents=[agent], tasks=[task]).kickoff())
    assert session.trace.of("tool.call", "fetch_page") and HALF in seen[-1] and PAGE not in seen[-1]
