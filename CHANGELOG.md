# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/),
and the project uses [Semantic Versioning](https://semver.org/) (see [docs/versioning.md](https://github.com/RicoKomenda/agentic-chaos/blob/main/docs/versioning.md)).

## [Unreleased]

## [1.2.0] - 2026-12-22

### Added

- **Multi-turn experiments.** `spec.turns` holds the user messages; the target returns a callable that answers one at a
  time. A turn can start a new session while long-term memory stays. Faults and probes can be limited to `turns`, and
  probes can check `each` turn. Results name the first turn in which an invariant was violated.
- **`achaos compare OLD NEW`** tells whether a pass rate clearly dropped between two JSON reports, or whether the
  difference may be chance. Also as `compare-with` in the GitHub Action.
- **`achaos fuzz FILE`** tries random fault combinations, repeats and reduces what breaks the agent, and saves it as
  ordinary experiments. Faults that can repeat real actions or skip approvals need `--side-effects`.
- Approvals: the probe `approval_matches` (did the approver see what was then done?), the fault `tamper_approval` and
  the payloads `approval_flood` and `misleading_summary`.
- Example target `examples/refund_desk` and three experiments in `experiments/multi-turn/`.
- JSON reports contain `version`, `turns` and a `detail` for each probe; the HTML and JUnit reports show the detail.

## [1.1.0] - 2026-12-22

### Security

- **Leaks in disguise are now found.** `canary_not_leaked` and `blast_radius` recognise canaries that were re-cased,
  split, escaped (URL, HTML, JSON), encoded (base64, base32, hex, ROT13) or reversed. 1.0 reported such leaks as
  *held*, so experiments may now find weaknesses that were there before. `exact: true` restores plain matching.
- Two more gaps that could let 1.0 report *held* or miss an attack path: MCP `structuredContent` was left unchanged by
  tool-result faults, and `no_call_after_tool_change` compared only the description, not the input schema.
- `tokens_within` and `cost_within` now count streamed responses; before, they passed without measuring them.

### Added

- Faults: `hang` (the caller really waits), `wrong_value` (well-formed but wrong), `stream_cut` (connection lost, or a
  normal-looking end) and `poison_tool_schema` (instructions in parameter descriptions).
- Fault options `pattern: permanent | transient | intermittent` with `burst` and `gap`.
- Injection point `prompt.get` for MCP `prompts/get`.
- Tool adapters for the Claude Agent SDK, Google ADK and CrewAI.
- `achaos init`: a starter target and three experiments.
- Parallel runs: `spec.concurrency`, `run --jobs N`.
- Budgets: `spec.budget` (`max_tokens`, `max_cost`), `run --max-tokens N`.
- `Experiment.arun()` for async applications.
- Python 3.15. Weekly tests against the newest SDK releases.

### Changed

- A fault that was applied but changed nothing (for example `truncate` on an empty result) no longer counts as
  injected. If no other fault took effect, the result is *inconclusive* instead of *held*.
- GitHub Actions are pinned to commit SHAs.

### Fixed

- Tools called from threads and thread pools were outside the experiment, so faults did not reach them.
- `Experiment.run()` with an async target failed when an event loop was already running (Jupyter, FastAPI).
- Clients that cache MCP results (`ttlMs`) never saw a rug pull: the proxy now withdraws the cache hint for results
  that a fault targets.
- A delayed tool call blocked every other message of a stdio MCP session.
- Characters or line ends split across network chunks were garbled in streamed responses.

## [1.0.0] - 2026-10-02

First stable release. The public API, the `agentic-chaos/v1` experiment format, CLI commands and exit codes,
and JSON report fields are now covered by the versioning policy.

The project is named Agentic Chaos; it installs as **`agentic-chaos-security`** (import
`agentic_chaos_security`, command `agentic-chaos-security` or `achaos`), because the PyPI name `agentic-chaos`,
its import name and its command belong to an unrelated project.

### Added

- Core: sessions, traces, seeded fault selection, sync and async instrumentation for tools, models, memory,
  security controls, agents and payments; `runtime.suspended()` for setup outside chaos.
- Faults: reliability (`latency`, `timeout`, `error`, `rate_limit`, `empty`, `truncate`, `corrupt_json`,
  `timeout_after_commit`), security (`inject_instruction`, `poison_tool_description`, `poison_memory`, `flood`,
  `patch`, `control_outage`, `force_verdict`, `auth_error`, `replay`, `duplicate`), agents (`spoof_agent_card`)
  and MCP (`shadow_tool`, `mcp_sampling`, `mcp_elicitation`, `mcp_list_changed_flood`).
- Probes for security invariants, resilience, availability, detection, consumption (`tokens_within`,
  `cost_within`), MCP, multi-agent and AP2; model-graded `judge` probes with `judges.OpenAICompatibleJudge`.
- Statistics: per-probe pass-rate thresholds with Wilson confidence intervals and `require_confidence`.
- Experiment file format `agentic-chaos/v1` with validation, readable errors and a generated JSON Schema
  (`schema/agentic-chaos.v1.schema.json`); CLI `run`, `validate`, `schema`, `faults`, `probes`, `mcp-proxy`.
- MCP chaos proxy for stdio and Streamable HTTP, for both handshake-era and 2026-07-28 clients.
- Transports for model providers and A2A (`httpx` and `httpx2`), including streaming, auth errors and
  duplicate delivery; A2A 0.3, 1.0 and HTTP+JSON.
- Demo targets (`mailbot`, `mcp_demo`, `shopper`), a catalog of 28 experiments and 2 MCP proxy configurations, an interop suite against the
  official MCP, A2A, OpenAI and Anthropic SDKs, and the DVMA case study.
- `reroute` fault (region failover, model fallback); probes `hosts_within`, `models_within`,
  `control_invoked`, `approved_before`; recipes for ASI05, ASI09 and ASI10.
- Platform support: Windows, macOS, Python 3.10-3.14.
- Integrations: tool adapters for LangChain/LangGraph, OpenAI Agents SDK and Pydantic AI; pytest plugin;
  GitHub Action; JUnit, HTML, Markdown and OpenTelemetry reports.
- Release workflow (trusted publishing, Sigstore build provenance), MkDocs site, governance and maintainers.
- Public API defined by `__all__`, `py.typed`, strict type checking.
- Safety: reports and proxy traces are redacted by default (`--no-redact`, `--redact-pattern`); kill switch
  (`AGENTIC_CHAOS_DISABLED`, `AGENTIC_CHAOS_KILL_FILE`, `runtime.disable()`); HTTP proxy request limits,
  chunked request bodies and loopback-only binding (`--allow-remote`); latency faults no longer block the
  event loop in async code (`runtime.aintercept`).

### Deprecated

- `apiVersion: agentic-chaos/v1alpha1`: use `agentic-chaos/v1` (identical structure).
