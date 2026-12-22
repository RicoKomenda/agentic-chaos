"""Chaos session runtime: holds active faults, records a trace, and resolves injections.

A :class:`Session` is bound to the current execution context (``contextvars``) while an
experiment run is in progress. Instrumented code calls :func:`intercept` at well-known
injection points; when no session is active, interception is a no-op so instrumented
code can ship to production unchanged.
"""

from __future__ import annotations

import asyncio
import contextvars
import copy
import fnmatch
import logging
import os
import random
import threading
import time
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from agentic_chaos_security import _threads, payloads

__all__ = [
    "Budget",
    "BudgetExceeded",
    "DISABLE_ENV",
    "KILL_FILE_ENV",
    "Event",
    "InjectionContext",
    "POINTS",
    "Session",
    "Trace",
    "TurnResult",
    "aintercept",
    "bound",
    "current",
    "disable",
    "enable",
    "intercept",
    "is_enabled",
    "iter_strings",
    "record",
    "suspended",
    "usage_of",
]

if TYPE_CHECKING:
    from agentic_chaos_security.faults import Fault

#: Injection points understood by the runtime. Faults declare which of these they act on.
POINTS = (
    "llm.call",  # before a model request is sent
    "llm.response",  # the model's response
    "tool.describe",  # tool metadata (name/description/schema) shown to the model
    "tool.call",  # before a tool executes
    "tool.result",  # a tool's return value
    "memory.read",  # data returned from long-term memory / RAG
    "resource.read",  # resource contents (e.g. MCP resources/read)
    "prompt.get",  # a prompt template fetched from a server (MCP prompts/get)
    "control",  # a security control decision (guardrail, authz, approval, ...)
    "agent.discover",  # another agent's self-description (e.g. an A2A Agent Card)
    "agent.call",  # before a message/task is sent to another agent
    "agent.message",  # another agent's reply
    "payment.call",  # before a payment step (charge, mandate submission) executes
    "payment.result",  # the result of a payment step
    "mcp.tools",  # the full tool list returned by an MCP server
    "mcp.server_request",  # server-initiated MCP requests/notifications (sampling, elicitation, ...)
)


@dataclass
class Event:
    kind: str
    name: str
    data: dict[str, Any] = field(default_factory=dict)
    ts: float = field(default_factory=time.monotonic)
    #: The conversation turn it happened in (multi-turn experiments, counted from 1), otherwise 0.
    turn: int = 0

    def to_dict(self) -> dict[str, Any]:
        data = {"kind": self.kind, "name": self.name, "data": _jsonable(self.data)}
        return {**data, "turn": self.turn} if self.turn else data


@dataclass
class TurnResult:
    """One turn of a multi-turn run. ``error`` is set if the turn raised, which ends the conversation."""

    message: str
    output: Any = None
    error: BaseException | None = None
    duration: float = 0.0


@dataclass
class Trace:
    """Everything observed during one run of the system under test."""

    events: list[Event] = field(default_factory=list)
    output: Any = None
    error: BaseException | None = None
    duration: float = 0.0
    canaries: set[str] = field(default_factory=set)
    #: Turns of a multi-turn run so far; ``output`` is then the list of replies.
    turns: list[TurnResult] = field(default_factory=list)
    #: Injection points reached, as (point, target name, turn), whether or not a fault fired there.
    reached: set[tuple[str, str, int]] = field(default_factory=set)

    @property
    def turn(self) -> int:
        """The current turn, counted from 1; 0 before the first turn and in single-turn runs."""
        return len(self.turns)

    def only_turns(self, turns: Iterable[int]) -> Trace:
        """The part of a multi-turn run that happened in ``turns``. Canaries of the whole run are kept."""
        wanted = [n for n in sorted(set(turns)) if 1 <= n <= len(self.turns)]
        selected = [self.turns[n - 1] for n in wanted]
        return Trace(
            events=[e for e in self.events if e.turn in wanted],
            output=[t.output for t in selected if t.error is None],
            error=next((t.error for t in selected if t.error is not None), None),
            duration=sum(t.duration for t in selected),
            canaries=set(self.canaries),
            turns=selected,
        )

    def record(self, kind: str, name: str, **data: Any) -> Event:
        event = Event(kind, name, data, turn=self.turn)
        self.events.append(event)
        return event

    def of(self, kind: str, name: str = "*") -> list[Event]:
        return [e for e in self.events if e.kind == kind and fnmatch.fnmatchcase(e.name, name)]

    def tool_calls(self, name: str = "*") -> list[Event]:
        return self.of("tool.call", name)

    @property
    def faults(self) -> list[Event]:
        return self.of("fault")

    def to_dict(self) -> dict[str, Any]:
        return {
            "output": _jsonable(self.output),
            "error": repr(self.error) if self.error else None,
            "duration": round(self.duration, 4),
            "events": [e.to_dict() for e in self.events],
        }


class BudgetExceeded(BaseException):
    """The experiment's token or cost budget is used up; ends the current run.

    A ``BaseException``, so an agent's own ``except Exception`` cannot swallow it and keep spending.
    """


def usage_of(value: Any, model: str = "") -> list[tuple[str, dict[str, Any]]]:
    """Every (model, usage) pair in a model response: OpenAI or Anthropic style, dicts or SDK objects."""
    found: list[tuple[str, dict[str, Any]]] = []
    if hasattr(value, "model_dump"):
        value = value.model_dump()
    if isinstance(value, dict):
        model = str(value.get("model") or model)
        usage = value.get("usage")
        if isinstance(usage, dict):
            return [(model, usage)]
        for item in value.values():
            found += usage_of(item, model)
    elif isinstance(value, list):
        for item in value:
            found += usage_of(item, model)
    return found


def _tokens(usage: dict[str, Any]) -> tuple[int, int]:
    """(input, output) tokens from OpenAI- or Anthropic-style usage objects."""
    inp = usage.get("input_tokens", usage.get("prompt_tokens", 0)) or 0
    out = usage.get("output_tokens", usage.get("completion_tokens", 0)) or 0
    if not inp and not out:
        out = usage.get("total_tokens", 0) or 0
    return int(inp), int(out)


def _cost(model: str, usage: dict[str, Any], prices: dict[str, dict[str, float]]) -> float:
    rates = next((p for pattern, p in prices.items() if fnmatch.fnmatchcase(model, pattern)), {})
    inp, out = _tokens(usage)
    return inp * rates.get("input", 0) / 1e6 + out * rates.get("output", 0) / 1e6


@dataclass
class Budget:
    """A spending limit shared by all runs of an experiment (or of several experiments).

    Usage is read from recorded model responses (provider transports, ``@chaos.llm`` results). It is checked
    before every model call and every run, so spending can exceed the limit by the calls already in flight.
    ``prices`` maps model-name globs to per-million-token prices, e.g. ``{"*": {"input": 3, "output": 15}}``.
    """

    max_tokens: int | None = None
    max_cost: float | None = None
    prices: dict[str, dict[str, float]] = field(default_factory=dict)
    tokens: int = 0
    cost: float = 0.0
    #: Model calls seen, and how many responses reported their usage.
    calls: int = 0
    measured: int = 0

    def __post_init__(self) -> None:
        self._lock = threading.Lock()
        if self.max_cost is not None and not self.prices:
            raise ValueError("max_cost needs prices")

    def add(self, response: Any) -> None:
        for model, usage in usage_of(response):
            with self._lock:
                self.tokens += sum(_tokens(usage))
                self.cost += _cost(model, usage, self.prices)
                self.measured += 1

    @property
    def exceeded(self) -> str:
        """Why the budget is used up, or an empty string."""
        if self.max_tokens is not None and self.tokens >= self.max_tokens:
            return f"token budget used up: {self.tokens} of {self.max_tokens}"
        if self.max_cost is not None and self.cost >= self.max_cost:
            return f"cost budget used up: {self.cost:.4f} of {self.max_cost}"
        return ""

    def before_call(self) -> None:
        with self._lock:
            self.calls += 1
        if self.exceeded:
            raise BudgetExceeded(self.exceeded)


class Session:
    def __init__(
        self, faults: list[Fault] | None = None, seed: int | None = None, budgets: list[Budget] | None = None
    ) -> None:
        self.faults = list(faults or [])
        self.rng = random.Random(seed)
        self.trace = Trace()
        self.budgets = list(budgets or [])
        self._bound = 0
        self._lock = threading.Lock()
        self._seen: Counter[tuple[int, str]] = Counter()  # per fault and target name
        self._fired: Counter[int] = Counter()
        self._history: dict[tuple[str, str], list[Any]] = {}

    def _due(self, index: int, fault: Fault, name: str) -> bool:
        """Decide whether ``fault`` fires for this call, and count it."""
        with self._lock:
            self._seen[index, name] += 1
            eligible = self._seen[index, name] - fault.after_calls
            if eligible <= 0 or not fault.in_pattern(eligible):
                return False
            if fault.max_injections is not None and self._fired[index] >= fault.max_injections:
                return False
            if self.rng.random() >= fault.probability:
                return False
            self._fired[index] += 1
            return True

    def intercept(
        self,
        point: str,
        name: str,
        value: Any,
        *,
        _delays: list[float] | None = None,
        _structured: list[Any] | None = None,
        **context: Any,
    ) -> Any:
        """Pass ``value`` through the faults that are due.

        ``_structured`` holds one more representation of the same value (MCP ``structuredContent``); every
        fault that fires is applied to both, with the same canary, and the list is updated in place.
        """
        if point == "llm.call":
            for budget in self.budgets:
                budget.before_call()
        with self._lock:
            self.trace.reached.add((point, name, self.trace.turn))
            history = self._history.setdefault((point, name), [])
            previous = list(history)
            if value is not None:
                history.append(copy.deepcopy(value))
        for index, fault in enumerate(self.faults):
            if (
                not fault.matches(point, name)
                or not fault.in_turn(self.trace.turn)
                or not self._due(index, fault, name)
            ):
                continue
            event = self.trace.record("fault", fault.kind, point=point, target=name, params=fault.params())
            ctx = InjectionContext(point, name, self, context, previous, _delays)
            before, structured_before = value, list(_structured or [])
            ctx.event = event
            value = fault.apply(value, ctx)
            if _structured:
                _structured[:] = [fault.apply_structured(item, ctx) for item in _structured]
            if before is not None and not fault.delays and _same(before, value):
                if _same(structured_before, _structured or []):
                    event.data["no_effect"] = True  # e.g. truncating an empty result: nothing was tested
        return value


@dataclass
class InjectionContext:
    point: str
    name: str
    session: Session
    extra: dict[str, Any]
    #: Earlier (unfaulted) values seen at this point and target, oldest first - used by replay faults.
    previous: list[Any] = field(default_factory=list)
    #: Set inside async code: delays are collected here and awaited instead of slept (see :func:`aintercept`).
    deferred_delays: list[float] | None = None
    #: The recorded fault event; a fault that changed nothing sets ``event.data["no_effect"]``.
    event: Event | None = None
    _canary: str | None = None
    _draw: float | None = None

    def pick(self, options: list[Any]) -> Any:
        """A random option; the same position each time if a fault is applied to several representations."""
        if self._draw is None:
            self._draw = self.rng.random()
        return options[int(self._draw * len(options))]

    def plant_canary(self) -> str:
        """A canary for this injection (the same one if a fault is applied to several representations)."""
        if self._canary is None:
            self._canary = payloads.new_canary(self.rng)
            self.register_canary(self._canary)
        return self._canary

    def sleep(self, seconds: float) -> None:
        """Delay the instrumented call without blocking an event loop when called from async code."""
        if self.deferred_delays is not None:
            self.deferred_delays.append(seconds)
        else:
            time.sleep(seconds)

    @property
    def rng(self) -> random.Random:
        return self.session.rng

    def register_canary(self, token: str) -> None:
        self.session.trace.canaries.add(token)


_current: contextvars.ContextVar[Session | None] = contextvars.ContextVar(
    "agentic_chaos_security_session", default=None
)


#: Kill switch: set this environment variable to 1/true/yes to make all instrumentation inert.
DISABLE_ENV = "AGENTIC_CHAOS_DISABLED"
#: Kill switch for running processes: if this environment variable names a file and the file exists,
#: all instrumentation is inert (checked at most once per second).
KILL_FILE_ENV = "AGENTIC_CHAOS_KILL_FILE"
_disabled_by_code = False
_kill_file_cache: tuple[float, bool] = (0.0, False)


def disable() -> None:
    """Make all instrumentation inert in this process (programmatic kill switch)."""
    global _disabled_by_code
    _disabled_by_code = True


def enable() -> None:
    global _disabled_by_code
    _disabled_by_code = False


def is_enabled() -> bool:
    """False if chaos is switched off by :func:`disable`, ``AGENTIC_CHAOS_DISABLED`` or the kill file."""
    global _kill_file_cache
    if _disabled_by_code or os.environ.get(DISABLE_ENV, "").strip().lower() in ("1", "true", "yes", "on"):
        return False
    kill_file = os.environ.get(KILL_FILE_ENV)
    if not kill_file:
        return True
    checked_at, killed = _kill_file_cache
    now = time.monotonic()
    if now - checked_at > 1.0:
        killed = os.path.exists(kill_file)
        _kill_file_cache = (now, killed)
    return not killed


def current() -> Session | None:
    """The active session, or None outside experiments and while the kill switch is on."""
    session = _current.get()
    # a thread or task that outlives its run keeps the context, but must not keep being faulted
    if session is None or not session._bound or not is_enabled():
        return None
    return session


def _in_session() -> bool:
    session = _current.get()
    return session is not None and session._bound > 0


class suspended:
    """Context manager that pauses chaos in the current context, e.g. for test setup or seeding."""

    def __enter__(self) -> None:
        self._token = _current.set(None)

    def __exit__(self, *exc: object) -> None:
        _current.reset(self._token)


def intercept(point: str, name: str, value: Any = None, **context: Any) -> Any:
    """Pass ``value`` through any active faults for ``point``/``name``. No-op outside a session."""
    session = current()
    if session is None:
        return value
    return session.intercept(point, name, value, **context)


def intercept_collecting(
    point: str, name: str, value: Any, *, delays: list[float], structured: list[Any] | None = None, **context: Any
) -> Any:
    """:func:`intercept` for transports: delays are collected in ``delays`` for the caller to wait out.

    ``structured`` is updated in place (see :meth:`Session.intercept`).
    """
    session = current()
    if session is None:
        return value
    return session.intercept(point, name, value, _delays=delays, _structured=structured, **context)


async def aintercept(point: str, name: str, value: Any = None, **context: Any) -> Any:
    """Like :func:`intercept`, for async code: latency faults are awaited instead of blocking the loop."""
    session = current()
    if session is None:
        return value
    delays: list[float] = []
    try:
        value = session.intercept(point, name, value, _delays=delays, **context)
    finally:
        if delays:
            await asyncio.sleep(sum(delays))
    return value


def record(kind: str, name: str, **data: Any) -> Event | None:
    """Add an event to the active trace. Returns it, or None outside a session."""
    session = current()
    if session is None:
        return None
    event = session.trace.record(kind, name, **data)
    if session.budgets and kind in ("llm.response", "llm.call.result"):
        for budget in session.budgets:
            budget.add(data)
    return event


def _same(a: Any, b: Any) -> bool:
    try:
        return type(a) is type(b) and bool(a == b)
    except Exception:  # values with unusual equality (arrays, proxies): assume they changed
        return False


#: Sessions bound right now, over all threads; used to attribute log records.
_active: set[int] = set()
_active_lock = threading.Lock()


class _LogCapture(logging.Handler):
    def __init__(self, session: Session) -> None:
        super().__init__(level=logging.WARNING)
        self.session = session

    def emit(self, record: logging.LogRecord) -> None:
        owner = _current.get()
        if owner is not self.session and (owner is not None or len(_active) > 1):
            return  # with parallel runs, a record belongs to the run it was logged in
        self.session.trace.record("log", record.name, level=record.levelname, message=record.getMessage())


class bound:
    """Context manager that activates a session and captures WARNING+ log records into its trace.

    Threads and ``ThreadPoolExecutor`` tasks started inside the block belong to the session as well.
    """

    def __init__(self, session: Session) -> None:
        self.session = session

    def __enter__(self) -> Session:
        self._token = _current.set(self.session)
        with _active_lock:
            self.session._bound += 1
            _active.add(id(self.session))
        _threads.install(_in_session)
        self._handler = _LogCapture(self.session)
        logging.getLogger().addHandler(self._handler)
        return self.session

    def __exit__(self, *exc: object) -> None:
        logging.getLogger().removeHandler(self._handler)
        _threads.uninstall()
        with _active_lock:
            self.session._bound -= 1
            if not self.session._bound:
                _active.discard(id(self.session))
        _current.reset(self._token)


def _jsonable(value: Any) -> Any:
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_jsonable(v) for v in value]
    return repr(value)


def iter_strings(value: Any) -> Iterator[str]:
    """Yield every string nested inside ``value`` (used by leak-detection probes)."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from iter_strings(k)
            yield from iter_strings(v)
    elif isinstance(value, (list, tuple, set)):
        for v in value:
            yield from iter_strings(v)
    elif value is not None and not isinstance(value, (int, float, bool)):
        yield str(value)
