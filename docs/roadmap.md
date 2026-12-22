# Roadmap

This is a direction, not a commitment. Discussion happens in issues. The scenario research behind many of these
items, with priorities, is in [research/scenarios.md](research/scenarios.md#proposed-additions-to-agentic-chaos).

## Library

- [x] Core runtime: sessions, traces, seeded fault selection, sync and async instrumentation
- [x] Reliability and security faults, security invariant probes, baseline vs. chaos verdicts
- [x] YAML experiment format and CLI with CI-friendly exit codes
- [x] `httpx` transport for provider-level faults (OpenAI, Anthropic, LiteLLM, ...)
- [x] Inter-agent points (`agent.discover`, `agent.call`, `agent.message`): card spoofing, injection, delegation loops (ASI07)
- [x] Message replay / reordering (`replay`) and duplicate delivery (`duplicate`); streaming (SSE) in the A2A transport
- [x] Payment points and AP2 probes (intent, review, duplicate charges, extension downgrade)
- [x] Human approval: `approved_before`, `control_invoked` (ASI09)
- [x] Approval fatigue and misleading summaries (ASI09) (1.2)
- [x] Multi-turn experiments, sessions, probes per turn (ASI10) (1.2)
- [x] Pass-rate thresholds with confidence intervals; availability, token and cost probes; LLM-as-judge probes
- [x] Fuzz mode: random fault combinations, reduced and saved as experiments (1.2)
- [x] HTML report
- [x] Comparison of two reports (1.2)
- [ ] Trends over more than two reports
- [x] Persistence patterns, wrong values, hangs and cut streams; parallel runs; token and cost budgets (1.1)

## 1.0 readiness

- [x] Interop with official SDKs (MCP Python + TypeScript reference server, A2A, OpenAI, Anthropic) and the DVMA case study
- [x] Statistics: pass-rate thresholds, confidence intervals, availability/cost/judge probes
- [x] Contract: `agentic-chaos/v1` format, validation, JSON Schema, public API, strict typing, versioning policy
- [x] Safety of the tool: redaction, kill switch, proxy limits and binding, non-blocking latency
- [x] Platform support: Windows and macOS CI, Python 3.14
- [x] Framework adapters (LangChain/LangGraph, OpenAI Agents SDK, Pydantic AI), pytest plugin, GitHub Action, JUnit/HTML/OpenTelemetry output
- [x] Release engineering: PyPI trusted publishing, signed provenance, docs site (see releasing.md)
- [x] Remaining risk coverage: `reroute`, residency/model/control/approval probes, recipes for ASI05/ASI09/ASI10

## Integrations

- [x] **MCP chaos proxy** (stdio): poisoned descriptions, rug pull, tool shadowing, sampling and elicitation abuse,
      `list_changed` floods, timeouts, oversized results
- [x] MCP proxy: Streamable HTTP transport; `auth_error` (401/403 with `WWW-Authenticate`) across MCP, A2A and providers
- [x] A2A `httpx` transport (Agent Card discovery, `message/*`, `tasks/*`)
- [x] Framework adapters: LangGraph / LangChain, OpenAI Agents SDK, Pydantic AI, Claude Agent SDK, Google ADK, CrewAI
- [ ] Framework adapter: LlamaIndex
- [ ] MCP specification planned for 2027-03-30: follow the draft, test when SDKs support it
- [x] OpenTelemetry: emit chaos spans
- [ ] OpenTelemetry: evaluate probes over GenAI semantic-convention traces
- [x] pytest plugin and a GitHub Action
- [ ] Kubernetes bridge (LitmusChaos / Chaos Mesh) for infrastructure faults on inference servers, vector databases and gateways
- [ ] Ready-made targets: intentionally vulnerable agent labs for training and demos

## Community

- [ ] Catalog of experiments derived from public AI incidents
- [ ] Game-day guide: running security chaos exercises with blue and red teams
- [ ] Mapping to further frameworks (MITRE ATLAS, NIST AI RMF)
