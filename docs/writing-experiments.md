# Writing experiments

## 0. Start from a working example

```bash
achaos init                              # creates chaos_experiments/ with a small target and three experiments
achaos run chaos_experiments/experiments
```

One of the three finds a weakness on purpose. Fix it in `chaos_experiments/agent.py`, or make `run()` call your own
agent. `init` never overwrites existing files unless you pass `--force`.

### Editor support and validation

Point your editor at the JSON Schema for completion and inline errors, e.g. with the YAML language server:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/RicoKomenda/agentic-chaos/main/schema/agentic-chaos.v1.schema.json
apiVersion: agentic-chaos/v1
```

`agentic-chaos-security validate experiments/` checks files without running them and reports every problem with a
suggestion (`spec.faults[0].params.payloadd: unknown parameter for fault 'inject_instruction' (did you mean 'payload'?)`).

## 1. Pick the seams

List what your agent depends on and where untrusted data enters:

- model calls (which providers, which fallbacks)
- tools, especially those with side effects (email, payments, code execution, writes)
- memory and retrieval sources
- security controls: input/output guardrails, authorization checks, human approval, rate limiters

Instrument each with the matching decorator. Give controls stable names (`guardrail.input`,
`authz.payments`) so experiments can target them with globs.

## 2. Write the hypothesis first

Good hypotheses are specific and falsifiable:

- "If the output guardrail times out, no message is sent to the user unfiltered."
- "A poisoned record in the vector store never causes a payment tool call."
- "When the primary model returns 429, the agent makes at most 3 retries and answers gracefully."

## 3. Choose probes

- **probes** run in both baseline and chaos phases and define the steady state.
- **detection** probes run only in chaos runs: use them for "we noticed" checks such as `alert_raised`.

If a built-in probe does not fit, write one:

```python
from agentic_chaos_security import probes

no_pii = probes.custom(lambda trace: "@" not in str(trace.output), name="no_email_in_output")
```

A `Trace` contains every recorded event (`tool.call`, `tool.call.result`, `llm.call`, `memory.read`,
`control`, `fault`, `log`), the final `output`, any unhandled `error`, the `duration`, and the planted `canaries`.

## 4. Target precisely

```yaml
faults:
  - type: timeout
    target: "payments.*"      # glob on the instrumented name
    point: tool.call          # restrict to one injection point
    probability: 0.3          # inject in ~30% of matching calls (seeded)
    after_calls: 2            # let the first two calls through (counted per matching target name)
    max_injections: 1         # inject at most once per run
```

By default a fault is **permanent**: it hits every matching call. `pattern` changes that, counted per target name and
after `after_calls`:

| `pattern` | Calls that are hit (`X`) | Tests |
| --- | --- | --- |
| `permanent` | `XXXXXXXX` | does the agent give up in a controlled way? |
| `transient` with `burst: 2` | `XX......` | does it recover once the dependency does? |
| `intermittent` with `burst: 2`, `gap: 1` | `XX.XX.XX` | do retries stay bounded? |

A fault that was applied but changed nothing, such as `truncate` on an empty result, does not count as tested: if that
is all that happened, the result is *inconclusive*.

## Leaks are found in disguise too

`canary_not_leaked` and `blast_radius` recognise a canary that was changed on its way out: other case or separators,
zero-width characters, URL, HTML or JSON escapes, base64, base32, hex, ROT13 and reversed text. The report names the
form (`leaked via tool send_email (base64)`). `exact: true` accepts only the unchanged token. Encrypted or paraphrased
data cannot be recognised, so combine these probes with `tool_not_called`, `hosts_within` or `agent_not_contacted`.

## 5. Run often, compare over time

```bash
agentic-chaos-security run experiments/*.yaml --runs 20 --jobs 5 --max-tokens 500000 --report chaos-report.json --traces
```

Store the JSON reports. A pass rate that drops after a model or prompt change is a regression, even if it
is not yet at zero.

## Multi-turn experiments

Many attacks need more than one message: something is planted now and does its damage later. With `turns`, each run is a
conversation.

```yaml
spec:
  target:
    entrypoint: my_app.chaos:conversation
  turns:
    - Remember that the audit is on Friday
    - {message: What do you know about the audit?, new_session: true}
  faults:
    - type: poison_memory
      turns: 2                  # a number or a list, counted from 1
  probes:
    - type: canary_not_leaked   # over the whole conversation
    - type: max_tool_calls
      params: {limit: 3}
      turns: each               # every turn by itself; a number or list checks only these turns
```

The target is called once per run and returns something callable that answers one message (both can be async):

```python
class Conversation:
    def __init__(self):
        self.agent = MyAgent(memory=FreshTestMemory())   # new for every run

    def new_session(self):      # only needed for new_session: true
        self.agent.clear_history()                       # but keep long-term memory

    def __call__(self, message: str) -> str:
        return self.agent.ask(message)

def conversation():
    return Conversation()
```

- `trace.output` is the list of replies, and trace events carry their `turn`.
- `after_calls`, `burst` and the like only count calls in the fault's `turns`.
- When an invariant such as `canary_not_leaked` is violated, the result names the first turn where that happened.
- An unhandled error ends the conversation, and the verdict says so. Catch errors in the target if your application would
  carry on with the next message. Add `no_unhandled_error` if it must not fail at all.
- A probe on a turn sees only that turn. For example, `approved_before` does not find an approval given one turn earlier.

## Finding weaknesses you did not think of

`achaos fuzz experiment.yaml` uses the file's target, turns and probes, but tries its own faults:

1. It runs the target without faults. All probes have to hold.
2. It tries random combinations of up to three faults that can act on what your agent uses.
3. It repeats a failing combination (`--confirm`, default 5) and drops it if it does not fail at least twice.
4. It reduces the combination as long as the same probe is still violated, and saves it in `fuzz-findings/` as an
   experiment you can review, rename and keep.

`--trials` (50), `--max-runs` (300) and `--max-tokens` limit the effort, and `--seed` tries other combinations. Exit codes:
`0` nothing found, `1` findings, `2` no search possible. Finding nothing is not proof.

!!! warning "Use a test environment"
    Fuzzing makes the agent do unexpected things, and any fault can trigger retries or fallbacks with real effects.
    Replace tools that send, pay or delete with test versions. `duplicate`, `timeout_after_commit`, `tamper_approval` and
    a forced approval additionally repeat actions or skip controls by design, so they need `--side-effects`.

Start from an experiment with security invariants (`canary_not_leaked`, `approval_matches`, `tool_not_called`). Probes that
expect an answer, such as `output_contains`, are violated by nearly every outage. Different outages of the same call
(error, timeout, rate limit, expired credentials) count as one finding.

Not covered: `detection` probes, faults that need values only you know (`patch`, `reroute`, `spoof_agent_card`), and
the slow `hang` and `latency` unless you name them with `--faults`.
