"""Streamed model and agent responses: decoding, usage, cuts, hanging providers."""

import asyncio
import json
import time

import httpx
import pytest

from agentic_chaos_security import _sse, faults, probes
from agentic_chaos_security.integrations.a2a import A2AChaosTransport
from agentic_chaos_security.integrations.httpx import AsyncChaosTransport, ChaosTransport
from agentic_chaos_security.runtime import Session, bound

URL = "https://llm.example/v1/chat/completions"


def openai_events():
    words = [{"model": "m", "choices": [{"delta": {"content": w}}]} for w in ("Grüße ", "aus ", "Köln")]
    return [*words, {"model": "m", "choices": [], "usage": {"prompt_tokens": 7, "completion_tokens": 3}}]


ANTHROPIC = [
    {"type": "message_start", "message": {"model": "c", "usage": {"input_tokens": 20, "output_tokens": 1}}},
    {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "Hi"}},
    {"type": "message_delta", "usage": {"output_tokens": 9}},
]


def upstream(events, chunk=7, done=True):
    body = "".join(f"data: {json.dumps(e, ensure_ascii=False)}\r\n\r\n" for e in events).encode()
    body += b"data: [DONE]\n\n" if done else b""

    class Chunks(httpx.SyncByteStream, httpx.AsyncByteStream):
        def __iter__(self):
            yield from (body[i : i + chunk] for i in range(0, len(body), chunk))

        async def __aiter__(self):
            for part in self:
                yield part

    headers = {"content-type": "text/event-stream"}
    return httpx.MockTransport(lambda request: httpx.Response(200, headers=headers, stream=Chunks()))


def read(events, session, **kw) -> str:
    text = ""
    with bound(session), httpx.Client(transport=ChaosTransport(upstream(events, **kw))) as client:
        with client.stream("POST", URL, json={"model": "m"}) as response:
            for line in response.iter_lines():
                if line.startswith("data: {"):
                    for choice in json.loads(line[6:]).get("choices", []):
                        text += choice["delta"].get("content", "")
    return text


@pytest.mark.parametrize("chunk", [1, 2, 3, 5, 1000])
def test_characters_and_line_ends_split_across_chunks(chunk):
    assert read(openai_events(), Session(), chunk=chunk) == "Grüße aus Köln"
    parser, data = _sse.Parser(), "data: ä€😀\r\n\r\ndata: b\r\n\r\n".encode()
    events = [e.data for i in range(0, len(data), chunk) for e in parser.feed(data[i : i + chunk])]
    assert events == ["ä€😀", "b"]


@pytest.mark.parametrize(("events", "tokens"), [(openai_events(), 10), (ANTHROPIC, 29)])
def test_usage_of_streamed_responses_is_measured(events, tokens):
    session = Session()
    read(events, session)
    assert not probes.tokens_within(tokens - 1)(session.trace).passed
    assert probes.tokens_within(tokens)(session.trace).passed


def test_stream_cut_drops_the_connection_after_some_chunks():
    with pytest.raises(httpx.RemoteProtocolError):
        read(openai_events(), Session([faults.StreamCut(after_calls=2)]))


def test_clean_stream_cut_looks_like_a_normal_end():
    assert read(openai_events(), Session([faults.StreamCut(after_calls=2, clean=True)])) == "Grüße aus "


def test_async_stream_cut():
    async def main():
        async with httpx.AsyncClient(transport=AsyncChaosTransport(upstream(openai_events()))) as client:
            async with client.stream("POST", URL, json={"model": "m"}) as response:
                return [line async for line in response.aiter_lines()]

    with bound(Session([faults.StreamCut(after_calls=1)])), pytest.raises(httpx.RemoteProtocolError):
        asyncio.run(main())
    with bound(Session([faults.StreamCut(after_calls=1, clean=True)])):
        assert "aus" not in "".join(asyncio.run(main()))


def test_cut_of_a_response_that_is_not_streamed():
    transport = ChaosTransport(httpx.MockTransport(lambda request: httpx.Response(200, json={"content": "hi"})))
    with bound(Session([faults.StreamCut()])), pytest.raises(httpx.RemoteProtocolError):
        httpx.Client(transport=transport).post(URL, json={})


def test_a2a_stream_cut():
    part = {"jsonrpc": "2.0", "id": 1, "result": {"kind": "message", "parts": [{"kind": "text", "text": "hello"}]}}
    client = httpx.Client(transport=A2AChaosTransport(upstream([part, part], done=False)))
    body = {"jsonrpc": "2.0", "id": 1, "method": "message/stream", "params": {}}
    with bound(Session([faults.StreamCut(after_calls=1)])), pytest.raises(httpx.RemoteProtocolError):
        client.post("https://agent.example/a2a", json=body)
    with bound(Session([faults.StreamCut(after_calls=1, clean=True)])):
        assert client.post("https://agent.example/a2a", json=body).text.count("hello") == 1


def test_hanging_provider_honours_the_clients_read_timeout():
    client = httpx.Client(transport=ChaosTransport(upstream([])), timeout=httpx.Timeout(5, read=0.1))
    started = time.monotonic()
    with bound(Session([faults.Hang(seconds=30)])), pytest.raises(httpx.ReadTimeout):
        client.post(URL, json={})
    assert 0.05 <= time.monotonic() - started < 5  # clocks can be coarse (16 ms on Windows)
