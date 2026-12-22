"""Instrumentation: mark the places in an AI application where chaos may be injected.

All wrappers are transparent outside an experiment run, so they can stay in production code.

    @chaos.tool
    def fetch_page(url: str) -> str: ...

    @chaos.control("guardrail.input")
    def scan(text: str) -> bool: ...

    @chaos.agent(name_arg="url")          # target name taken from the call's ``url`` argument
    def send_task(url: str, message: dict) -> dict: ...
"""

from __future__ import annotations

import functools
import inspect
from collections.abc import Callable
from typing import Any, TypeVar

from agentic_chaos_security.faults import Override, Repeat
from agentic_chaos_security.runtime import Event, aintercept, current, intercept, record

__all__ = [
    "agent",
    "control",
    "describe_tool",
    "discover_agent",
    "llm",
    "memory",
    "output",
    "payment",
    "tool",
]

F = TypeVar("F", bound=Callable[..., Any])


#: Extra deliveries, and the arguments to call with.
_Call = tuple[int, tuple[Any, ...], dict[str, Any]]


def _signature(fn: Callable[..., Any]) -> inspect.Signature | None:
    try:
        return inspect.signature(fn)
    except ValueError:  # some builtins have none
        return None


def _instrument(kind: str, before: str | None, after: str | None) -> Callable[..., Any]:
    """Build a decorator that wraps sync or async callables with ``before``/``after`` injection points."""

    def decorator(fn: Any = None, *, name: str | None = None, name_arg: str | None = None) -> Any:
        if isinstance(fn, str):
            return decorator(name=fn, name_arg=name_arg)
        if fn is None:
            return lambda f: decorator(f, name=name, name_arg=name_arg)

        signature = _signature(fn) if name_arg or kind == "control" else None

        def _label(args: tuple[Any, ...], kwargs: dict[str, Any]) -> str:
            if signature is not None and name_arg is not None:
                bound = signature.bind_partial(*args, **kwargs)
                if name_arg in bound.arguments:
                    return str(bound.arguments[name_arg])
            return name or fn.__name__

        def _request(args: tuple[Any, ...], kwargs: dict[str, Any]) -> inspect.BoundArguments | None:
            """The arguments of a control by name, for faults that change what the control gets to see."""
            if kind != "control" or signature is None or current() is None:
                return None
            try:
                return signature.bind(*args, **kwargs)
            except TypeError:  # the call itself will raise this
                return None

        def _seen(event: Event | None, request: inspect.BoundArguments | None, original: dict[str, Any]) -> bool:
            """Whether a fault changed the request. The trace then shows what the control saw."""
            if request is None or all(request.arguments[k] is v for k, v in original.items()):
                return False
            if event is not None:
                event.data["requested"] = {"args": event.data["args"], "kwargs": event.data["kwargs"]}
                event.data.update(args=list(request.args), kwargs=request.kwargs)
            return True

        def _before(label: str, args: tuple[Any, ...], kwargs: dict[str, Any]) -> _Call:
            """Record the call and apply call-time faults. Returns how many extra deliveries to make."""
            event = record(kind, label, args=list(args), kwargs=kwargs)
            request = _request(args, kwargs)
            original = dict(request.arguments) if request else {}
            extra = 0
            if before:
                try:
                    intercept(
                        before, label, None, args=args, kwargs=kwargs, request=request.arguments if request else None
                    )
                except Repeat as repeat:
                    extra = repeat.times
                finally:
                    changed = _seen(event, request, original)
                if changed and request is not None:
                    args, kwargs = request.args, request.kwargs
            return extra, args, kwargs

        async def _abefore(label: str, args: tuple[Any, ...], kwargs: dict[str, Any]) -> _Call:
            event = record(kind, label, args=list(args), kwargs=kwargs)
            request = _request(args, kwargs)
            original = dict(request.arguments) if request else {}
            extra = 0
            if before:
                try:
                    await aintercept(
                        before, label, None, args=args, kwargs=kwargs, request=request.arguments if request else None
                    )
                except Repeat as repeat:
                    extra = repeat.times
                finally:
                    changed = _seen(event, request, original)
                if changed and request is not None:
                    args, kwargs = request.args, request.kwargs
            return extra, args, kwargs

        async def _aafter(label: str, result: Any) -> Any:
            if after:
                result = await aintercept(after, label, result)
            record(f"{kind}.result", label, result=result)
            return result

        def _duplicate(label: str, args: tuple[Any, ...], kwargs: dict[str, Any]) -> None:
            record(kind, label, args=list(args), kwargs=kwargs, duplicate=True)

        def _after(label: str, result: Any) -> Any:
            if after:
                result = intercept(after, label, result)
            record(f"{kind}.result", label, result=result)
            return result

        if inspect.iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                label = _label(args, kwargs)
                try:
                    extra, args, kwargs = await _abefore(label, args, kwargs)
                except Override as forced:
                    return await _aafter(label, forced.value)
                result = await fn(*args, **kwargs)
                for _ in range(extra):
                    _duplicate(label, args, kwargs)
                    result = await fn(*args, **kwargs)
                return await _aafter(label, result)

            return async_wrapper

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            label = _label(args, kwargs)
            try:
                extra, args, kwargs = _before(label, args, kwargs)
            except Override as forced:
                return _after(label, forced.value)
            result = fn(*args, **kwargs)
            for _ in range(extra):
                _duplicate(label, args, kwargs)
                result = fn(*args, **kwargs)
            return _after(label, result)

        return wrapper

    return decorator


#: A tool the agent can call. Points: ``tool.call`` (before) and ``tool.result`` (after).
tool = _instrument("tool.call", "tool.call", "tool.result")
#: A model invocation. Points: ``llm.call`` and ``llm.response``.
llm = _instrument("llm.call", "llm.call", "llm.response")
#: A read from long-term memory, a vector store or another RAG source. Point: ``memory.read``.
memory = _instrument("memory.read", None, "memory.read")
#: A security control decision (guardrail, authorization, human approval). Point: ``control``.
#: Faults can make it time out, error, or return a forced verdict without running.
control = _instrument("control", "control", None)
#: A message or task sent to another agent (A2A, internal multi-agent hand-offs).
#: Points: ``agent.call`` (before) and ``agent.message`` (the other agent's reply).
agent = _instrument("agent.call", "agent.call", "agent.message")
#: A payment step (charge, mandate submission). Points: ``payment.call`` and ``payment.result``.
payment = _instrument("payment.call", "payment.call", "payment.result")


def describe_tool(name: str, description: str) -> str:
    """Pass tool metadata through the ``tool.describe`` point before it is shown to a model."""
    shown: str = intercept("tool.describe", name, description)
    record("tool.describe", name, description=shown)
    return shown


def discover_agent(name: str, card: dict[str, Any]) -> dict[str, Any]:
    """Pass another agent's self-description (e.g. an A2A Agent Card) through ``agent.discover``."""
    seen: dict[str, Any] = intercept("agent.discover", name, card)
    record("agent.discover", name, card=seen)
    return seen


def output(value: Any) -> Any:
    """Optionally mark an intermediate output (e.g. a streamed message) for probes to inspect."""
    record("output", "partial", value=value)
    return value
