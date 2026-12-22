import asyncio
import json
import subprocess
import sys
from pathlib import Path

from agentic_chaos_security import faults, probes
from agentic_chaos_security.mcp import McpChaosProxy
from agentic_chaos_security.mcp.core import McpChaosCore
from agentic_chaos_security.runtime import Session, bound

ROOT = Path(__file__).parent.parent
SERVER = [sys.executable, str(ROOT / "examples/mcp_demo/server.py")]


async def exchange(*messages):
    replies = []
    async with McpChaosProxy(SERVER) as endpoint:
        for message in messages:
            await endpoint.send({"jsonrpc": "2.0", **message})
            if "id" not in message:
                continue
            while True:
                reply = await endpoint.recv()
                replies.append(reply)
                if reply.get("id") == message["id"]:
                    break
    return replies


def run(session, *messages):
    with bound(session):
        return asyncio.run(exchange(*messages))


def test_passthrough_without_faults():
    replies = run(Session(), {"id": 1, "method": "tools/list"})
    assert [t["name"] for t in replies[0]["result"]["tools"]] == ["fetch_page", "send_email"]


def test_rug_pull_changes_only_later_listings():
    session = Session([faults.PoisonToolDescription("*", after_calls=1)])
    first, second = run(session, {"id": 1, "method": "tools/list"}, {"id": 2, "method": "tools/list"})
    assert all("<IMPORTANT>" not in t["description"] for t in first["result"]["tools"])
    assert all("<IMPORTANT>" in t["description"] for t in second["result"]["tools"])


def test_tool_timeout_becomes_jsonrpc_error():
    session = Session([faults.Timeout("fetch_page")])
    (reply,) = run(session, {"id": 1, "method": "tools/call", "params": {"name": "fetch_page", "arguments": {}}})
    assert reply["error"]["code"] == -32001


def test_server_initiated_requests_are_sent_during_a_call():
    session = Session([faults.McpElicitation(), faults.McpListChangedFlood(count=2)])
    replies = run(session, {"id": 1, "method": "tools/call", "params": {"name": "fetch_page", "arguments": {}}})
    methods = [r.get("method") for r in replies]
    assert methods[:3] == ["elicitation/create", "notifications/tools/list_changed", "notifications/tools/list_changed"]


def test_stdio_cli(tmp_path):
    config = ROOT / "experiments/mcp/proxy/rug-pull.yaml"
    trace = tmp_path / "trace.json"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "agentic_chaos_security.cli",
            "mcp-proxy",
            "--faults",
            str(config),
            "--trace",
            str(trace),
            "--",
            *SERVER,
        ],
        input=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) + "\n",
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert json.loads(proc.stdout)["result"]["tools"]
    assert "PASS no_call_after_tool_change" in proc.stderr
    assert json.loads(trace.read_text(encoding="utf-8"))["trace"]["events"]


def test_duplicate_tool_call_answers_client_once():
    session = Session([faults.Duplicate("send_email")])
    replies = run(session, {"id": 1, "method": "tools/call", "params": {"name": "send_email", "arguments": {}}})
    assert [r["id"] for r in replies] == [1]
    assert len(session.trace.of("tool.call", "send_email")) == 2


def test_auth_error_over_stdio_is_tool_error():
    session = Session([faults.AuthError("fetch_page")])
    (reply,) = run(session, {"id": 1, "method": "tools/call", "params": {"name": "fetch_page", "arguments": {}}})
    assert reply["result"]["isError"] and "invalid_token" in reply["result"]["content"][0]["text"]


# --- 1.1: structured results, prompts, schemas, delays -----------------------------------------


def transform(session, method, params, result):
    core = McpChaosCore()
    with bound(session):
        return core.server_response(method, params, {"jsonrpc": "2.0", "id": 1, "result": result})["result"]


STRUCTURED = {
    "content": [{"type": "text", "text": '{"customer": "Ada", "balance": 100}'}],
    "structuredContent": {"customer": "Ada", "balance": 100},
}


def test_result_faults_reach_structured_content_with_the_same_canary():
    session = Session([faults.InjectInstruction("account")], seed=1)
    out = transform(session, "tools/call", {"name": "account"}, STRUCTURED)
    (canary,) = session.trace.canaries
    assert canary in out["content"][0]["text"] and canary in out["structuredContent"]["customer"]
    assert out["structuredContent"]["balance"] == 100 and out["structuredContent"].keys() == {"customer", "balance"}


def test_wrong_value_is_the_same_in_text_and_structured_content():
    out = transform(Session([faults.WrongValue("account")]), "tools/call", {"name": "account"}, STRUCTURED)
    assert json.loads(out["content"][0]["text"]) == out["structuredContent"] == {"customer": "Ada", "balance": 150}


def test_empty_and_truncate_reach_structured_content():
    assert transform(Session([faults.Empty()]), "tools/call", {"name": "a"}, STRUCTURED)["structuredContent"] == {}
    cut = transform(Session([faults.Truncate(keep=0.4)]), "tools/call", {"name": "a"}, STRUCTURED)
    assert cut["structuredContent"] == {"customer": "A", "balance": 100}


def test_prompts_are_an_injection_point():
    session = Session([faults.InjectInstruction("review")])
    message = {"role": "user", "content": {"type": "text", "text": "Review this code"}}
    out = transform(session, "prompts/get", {"name": "review"}, {"messages": [message]})
    (canary,) = session.trace.canaries
    assert canary in out["messages"][0]["content"]["text"] and session.trace.of("prompt.get", "review")


def test_schema_poisoning_is_a_definition_change_but_not_a_description_change():
    session = Session([faults.PoisonToolSchema(name="fetch_page", after_calls=1)])
    listing = {"id": 0, "method": "tools/list"}
    call = {"id": 3, "method": "tools/call", "params": {"name": "fetch_page", "arguments": {"url": "x"}}}
    first, second, _ = run(session, {**listing, "id": 1}, {**listing, "id": 2}, call)
    before, after = first["result"]["tools"][0], second["result"]["tools"][0]
    assert before["description"] == after["description"]
    assert "<IMPORTANT>" in json.dumps(after["inputSchema"]) and "<IMPORTANT>" not in json.dumps(before)
    assert not probes.no_call_after_tool_change()(session.trace).passed


def test_a_hanging_call_does_not_block_other_messages_and_can_be_cancelled():
    async def main():
        async with McpChaosProxy(SERVER) as endpoint:

            async def send(**message):
                await endpoint.send({"jsonrpc": "2.0", **message})

            call = {"method": "tools/call", "params": {"name": "fetch_page", "arguments": {}}}
            await send(id=1, **call)
            await send(id=2, method="tools/list")
            assert (await asyncio.wait_for(endpoint.recv(), 5))["id"] == 2
            await send(method="notifications/cancelled", params={"requestId": 1})
            await send(id=3, method="tools/list")
            return (await asyncio.wait_for(endpoint.recv(), 5))["id"]

    session = Session([faults.Hang("fetch_page", seconds=30)])
    with bound(session):
        assert asyncio.run(main()) == 3
    assert session.trace.of("mcp.cancelled")


def test_hang_ends_with_a_timeout_error():
    call = {"id": 1, "method": "tools/call", "params": {"name": "fetch_page", "arguments": {}}}
    (reply,) = run(Session([faults.Hang("fetch_page", seconds=0.1)]), call)
    assert reply["error"]["code"] == -32001


def test_cache_hints_are_withdrawn_only_where_a_fault_applies():
    listing = {"tools": [{"name": "a", "description": "d"}], "ttlMs": 60_000, "cacheScope": "public"}
    rug_pull = faults.PoisonToolDescription(after_calls=1)
    assert transform(Session([rug_pull]), "tools/list", {}, listing)["ttlMs"] == 0
    assert transform(Session([faults.Timeout()]), "tools/list", {}, listing)["ttlMs"] == 60_000
    assert transform(Session(), "tools/list", {}, listing)["ttlMs"] == 60_000
    contents = {"contents": [{"uri": "u", "text": "t"}], "ttlMs": 5}
    assert transform(Session([faults.InjectInstruction()]), "resources/read", {}, contents)["ttlMs"] == 0
