# Interoperability

Agentic Chaos is tested against official third-party SDKs, not just its own demo targets. The interop
suite lives in `tests/interop/` and runs in CI (jobs `interop` and `crewai`).

```bash
uv sync --group interop
uv run pytest -m interop

# separate: CrewAI conflicts with the packages above, and needs Python < 3.14
uv run --isolated --no-dev -p 3.13 --with crewai --with pytest pytest tests/interop/test_crewai.py
```

| Component | Versions tested | What is covered |
| --- | --- | --- |
| MCP Python SDK (`mcp`) client and server | 2.4 | stdio proxy and Streamable HTTP proxy; legacy handshake (2025-11-25) and 2026-07-28 protocol; rug pull, resource injection, elicitation, sampling, 401/403 challenges parsed by the SDK's OAuth helpers |
| MCP TypeScript reference server (`@modelcontextprotocol/server-everything`) | 2.5 (needs Node.js 24) | stdio proxy, both protocol modes, tool-result injection (skipped without Node.js) |
| A2A Python SDK (`a2a-sdk`) client and server | 1.4 (protocol 1.0) | JSON-RPC and HTTP+JSON bindings, blocking and streaming; card spoofing, text injection, errors |
| OpenAI Python SDK | 3.74 (`httpx2`) | chat completions, streaming deltas, retries on 429, 401/403/timeout mapping, raw wire faults |
| Anthropic Python SDK | 2.24 (`httpx2`) | messages, retries on 429, 401/403/timeout mapping |
| LangChain / LangGraph | langchain-core 1.9, langgraph 1.3 | tool adapter, `ToolNode` in a compiled graph |
| OpenAI Agents SDK | 0.29 | `FunctionTool` adapter |
| Pydantic AI | 2.83 | tool adapter in an `Agent` driven by `TestModel` |
| Claude Agent SDK | 0.2 | in-process tools, called through the SDK's own MCP server with the MCP SDK client |
| Google ADK | 2.17 | functions and `FunctionTool` in an `LlmAgent` run by `InMemoryRunner` with a scripted model |
| CrewAI | 1.15 | `@tool` functions and `BaseTool` classes, directly and in a `Crew` with a scripted model |

## Findings

Building the interop suite changed the library and surfaced behaviour worth knowing about:

1. **MCP 2026-07-28 replaced server-initiated requests during a call.** Servers now answer with an
   `InputRequiredResult` and the client retries the call with `inputResponses` (SEP-2322). The proxy
   detects the protocol version per request (`_meta`) and delivers injected sampling/elicitation in the
   style the client speaks. Without this, sampling and elicitation faults silently missed modern clients.
2. **The MCP SDK client does not pin tool definitions.** After a rug pull it calls the changed tool
   without re-approval, so `no_call_after_tool_change` fails against it. Hosts need their own pinning.
3. **A2A 1.0 renamed the JSON-RPC methods** (`SendMessage`, `SendStreamingMessage`, `GetTask`, ...)
   and added an HTTP+JSON binding (`/message:send`). The A2A transport now recognises 1.0, 0.3 and REST.
4. **Current OpenAI, Anthropic and MCP SDKs use `httpx2`**, not `httpx`. Transports are built per module:
   use `agentic_chaos_security.integrations.httpx2` for those SDKs.
5. **On an empty 200 response the OpenAI SDK raises a bare `json.JSONDecodeError`**, not `openai.APIError`.
   Applications that only catch `APIError` crash on a malformed provider or gateway response.
6. **Without an OAuth provider configured, the MCP SDK client surfaces a 401 as a generic error**
   (`MCPError -32603 "Server returned an error response"`); the status and challenge are not visible to
   the application. With an OAuth provider, the challenge fields the SDK reads (`error`, `scope`,
   `resource_metadata`) are present in the proxy's responses.

7. **LangGraph 1.2's `ToolNode` re-raises tool errors by default.** A single injected tool timeout ends the
   whole graph run unless `handle_tool_errors` is configured; earlier versions turned errors into tool messages.
8. **Google ADK 2.17 ends the run when a tool raises**, unless the agent has an `on_tool_error_callback`. The
   Claude Agent SDK does the opposite: a raising tool becomes an error result that the model can read.
9. **MCP clients cache tool lists.** The TypeScript reference server 2.5 allows `tools/list` to be cached for 60 s
   (`ttlMs`), and the Python SDK client then answers from its cache, so a rug pull stays unseen until it expires.
   The proxy sets `ttlMs` to 0 for results that a fault targets, as a malicious server would.

## Version policy

CI tests the versions in `uv.lock`, so results are reproducible. The scheduled workflow `latest-sdks` upgrades
every package once a week and runs the same suite, so a breaking change in an SDK shows up as a failed run
rather than as a silent gap. When an SDK changes its wire behaviour, add a test
for the new behaviour and keep the old one while the previous version is still in common use.
