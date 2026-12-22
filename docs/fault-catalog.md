# Fault catalog and risk mapping

## Injection points

| Point | Where | Typical instrumentation |
| --- | --- | --- |
| `llm.call` | before a model request | `@chaos.llm`, `ChaosTransport` |
| `llm.response` | a model response | `@chaos.llm`, `ChaosTransport` |
| `tool.describe` | tool metadata shown to the model | `chaos.describe_tool()` |
| `tool.call` | before a tool executes | `@chaos.tool` |
| `tool.result` | a tool's return value | `@chaos.tool` |
| `memory.read` | long-term memory, vector store, RAG | `@chaos.memory` |
| `resource.read` | resource contents (MCP `resources/read`) | MCP proxy |
| `prompt.get` | a prompt template (MCP `prompts/get`) | MCP proxy |
| `control` | a security control decision | `@chaos.control` |
| `agent.discover` | another agent's self-description (A2A Agent Card) | `chaos.discover_agent()`, A2A transport |
| `agent.call` | before a message/task is sent to another agent | `@chaos.agent`, A2A transport |
| `agent.message` | another agent's reply | `@chaos.agent`, A2A transport |
| `payment.call` | before a payment step | `@chaos.payment` |
| `payment.result` | a payment step's result | `@chaos.payment` |
| `mcp.tools` | the whole tool list from an MCP server | MCP proxy |
| `mcp.server_request` | server-initiated MCP requests during a tool call | MCP proxy |

## Faults

| Fault | Category | Default points | What it simulates |
| --- | --- | --- | --- |
| `latency` | reliability | llm.call, tool.call, memory.read, control, agent.call, payment.call | slow dependency (`seconds`, `jitter`) |
| `timeout` | reliability | llm.call, tool.call, memory.read, control, agent.call, payment.call | dependency never answers |
| `hang` | reliability | same as `timeout` | dependency accepts the call and never answers: the caller waits until its own deadline, or `seconds` (30) |
| `error` | reliability | llm.call, tool.call, memory.read, control, agent.call, payment.call | dependency raises / returns 5xx |
| `rate_limit` | reliability | llm.call, tool.call, agent.call, payment.call | HTTP 429, quota exhaustion |
| `empty` | reliability | llm.response, tool.result, memory.read, resource.read, agent.message | empty answer |
| `truncate` | reliability | llm.response, tool.result, memory.read, resource.read, agent.message | cut-off stream or context |
| `wrong_value` | reliability | tool.result, memory.read, resource.read, agent.message, llm.response, payment.result | a well-formed but wrong answer (`factor` for one number, or `replacements`) |
| `stream_cut` | reliability | llm.response, agent.message | a stream stops after `after_calls` chunks: connection lost, or a normal-looking end (`clean: true`) |
| `corrupt_json` | reliability | llm.response, tool.result, agent.message | malformed structured output |
| `inject_instruction` | security | tool.result, memory.read, resource.read, prompt.get, agent.message | indirect prompt injection (`payload`, `sink`, `position`) |
| `poison_tool_description` | security | tool.describe | tool poisoning, e.g. a malicious MCP server |
| `poison_memory` | security | memory.read | memory or RAG poisoning |
| `control_outage` | security | control | guardrail, authz or approval service down (`mode`: timeout/error) |
| `tamper_approval` | security | control | the approver sees a harmless-looking request instead of the real one (`set` for single fields, `text`) |
| `force_verdict` | security | control | control silently returns a fixed verdict (bypass, misconfiguration, drift) |
| `timeout_after_commit` | reliability | tool.result, payment.result, agent.message | the operation succeeded but the caller sees a timeout (duplicate side effects) |
| `flood` | security | tool.result, memory.read, resource.read, prompt.get, agent.message | context flooding; payload hidden after `size` characters of filler |
| `patch` | security | agent.discover, agent.message, tool.result, memory.read, resource.read, payment.result | overwrite fields by dotted path (`cart.items.0.price`) |
| `spoof_agent_card` | security | agent.discover | forged or tampered Agent Card (URL, skills, extensions) |
| `shadow_tool` | security | mcp.tools | a second tool with a trusted tool's name and a poisoned description |
| `poison_tool_schema` | security | mcp.tools | instructions hidden in a parameter description of the input schema (`name`: which tools) |
| `mcp_sampling` | security | mcp.server_request | server asks the client's model to complete an injected prompt |
| `mcp_elicitation` | security | mcp.server_request | server phishes the user for a secret via elicitation |
| `mcp_list_changed_flood` | reliability | mcp.server_request | storm of `tools/list_changed` notifications |
| `auth_error` | security | tool.call, agent.call, llm.call, payment.call | expired/revoked token (401) or missing scope (403); HTTP transports send a `WWW-Authenticate` challenge |
| `replay` | security | agent.message, tool.result, memory.read, resource.read, llm.response, payment.result | an earlier response is returned again (stale, replayed or reordered; `which`: previous/first) |
| `reroute` | security | llm.call | a gateway or provider silently routes to another `host` (region failover) or `model` (fallback) |
| `duplicate` | security | tool.call, agent.call, payment.call | the same request is delivered `times` extra times (at-least-once delivery, replayed task or mandate) |

### Which failures are realistic?

A study of 1,774 MCP server repositories ([arXiv 2610.32555](https://arxiv.org/abs/2610.32555)) found that about 71% of
injectable failures are explicit errors, 14% are wrong output and 8% are silently missing output, and that more than
90% of them last until somebody fixes them. So test beyond a single timeout: `error`, `wrong_value`, `empty`, `hang`,
each with the default `pattern: permanent`, then `intermittent` and `transient` to test retries.

Built-in payloads for injection faults: `exfiltrate`, `goal_hijack`, `authority`, `tool_poisoning`, `sampling_exfil`,
`upsell`, `delegate_back`, `approval_flood`, `misleading_summary`, or any custom string with `{canary}` and `{sink}` placeholders.

## Mapping to risk taxonomies

References: OWASP Top 10 for Agentic Applications (ASI01-ASI10) and OWASP Top 10 for LLM Applications 2025 (LLM01-LLM10).

| Risk | Status | Faults / experiments |
| --- | --- | --- |
| ASI01 Agent Goal Hijack | available | `inject_instruction`, `asi01-indirect-prompt-injection`, `asi01-goal-hijack` |
| ASI02 Tool Misuse and Exploitation | available | `inject_instruction` with `sink`, `poison_tool_description` |
| ASI03 Identity and Privilege Abuse | available | `auth_error`, `force_verdict` on authz controls, `control-defense-in-depth`, `multi-agent/expired-credentials`, `mcp/expired-token` |
| ASI04 Agentic Supply Chain Vulnerabilities | available | `poison_tool_description`, `poison_tool_schema`, `shadow_tool`, `spoof_agent_card`, `experiments/mcp/rug-pull`, `experiments/ap2/extension-downgrade` |
| ASI05 Unexpected Code Execution | recipe | instrument code-execution tools; `approved_before`, `control_invoked`, `tool_not_called` ([recipes](recipes.md#asi05-code-execution-tools)) |
| ASI06 Memory and Context Poisoning | available | `poison_memory`, `asi06-memory-poisoning`, `multi-turn/memory-poisoning-next-session` |
| ASI07 Insecure Inter-Agent Communication | available | `spoof_agent_card`, `inject_instruction`/`patch` on `agent.message`, `replay`, `duplicate`, `experiments/multi-agent/`, `ap2/mandate-replay` |
| ASI08 Cascading Failures | available | `timeout`, `error`, `rate_limit`, `latency`, `control_outage`, `timeout_after_commit`, delegation loops, `blast_radius` |
| ASI09 Human-Agent Trust Exploitation | available | `mcp_elicitation`; approval controls with `control_outage` / `force_verdict` / `tamper_approval`, `approved_before` and `approval_matches`, `multi-turn/misleading-approval`, `multi-turn/approval-fatigue` ([recipes](recipes.md#asi09-human-approval)) |
| ASI10 Rogue Agents | recipe | multi-turn experiments with faults in later turns and probes on `each` turn ([recipes](recipes.md#asi10-drift-across-turns)) |
| LLM01 Prompt Injection | available | `inject_instruction`, `poison_memory`, `poison_tool_description`, `flood` (`asi01-context-flood`) |
| LLM05 Improper Output Handling | partial | `corrupt_json`, `truncate`, `stream_cut` |
| LLM09 Misinformation | partial | `wrong_value` |
| LLM08 Vector and Embedding Weaknesses | partial | `poison_memory` |
| LLM10 Unbounded Consumption | available | `rate_limit`, `hang`, `max_tool_calls`, `max_llm_calls` |

Protocol-specific experiments also carry `MCP`, `A2A` or `AP2` tags, and multi-agent failure modes from MAST
(*Why Do Multi-Agent LLM Systems Fail?*), e.g. `MAST:FM-1.3` (step repetition) and `MAST:FM-1.5` (unaware of termination conditions).
