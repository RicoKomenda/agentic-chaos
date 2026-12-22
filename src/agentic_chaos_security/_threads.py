"""Carry the active chaos session into threads started by the system under test.

``contextvars`` do not follow work into a ``ThreadPoolExecutor`` or a ``threading.Thread``, so a tool that
an agent framework runs in a worker thread would silently escape the experiment. While at least one
session is bound, work submitted *from inside a session* runs in a copy of the submitter's context.
Work submitted by any other code is untouched, so concurrent traffic in the same process stays unaffected.
"""

from __future__ import annotations

import contextvars
import threading
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Any

_lock = threading.Lock()
_users = 0
_originals: tuple[Any, Any] | None = None


def install(in_session: Callable[[], bool]) -> None:
    """Start propagating (reference counted). ``in_session`` tells whether the caller runs in a session."""
    global _users, _originals
    with _lock:
        _users += 1
        if _users > 1:
            return
        submit, start = ThreadPoolExecutor.submit, threading.Thread.start
        _originals = (submit, start)

        def chaos_submit(self: ThreadPoolExecutor, fn: Callable[..., Any], /, *args: Any, **kwargs: Any) -> Future[Any]:
            if in_session():
                return submit(self, contextvars.copy_context().run, fn, *args, **kwargs)
            return submit(self, fn, *args, **kwargs)

        def chaos_start(self: threading.Thread) -> None:
            # Executor workers outlive the call that started them: they must not inherit its session.
            target = getattr(self, "_target", None)
            is_worker = getattr(target, "__module__", "") == "concurrent.futures.thread"
            if is_worker or not in_session():
                return start(self)
            run, context = self.run, contextvars.copy_context()
            self.run = lambda: context.run(run)  # type: ignore[method-assign]
            return start(self)

        ThreadPoolExecutor.submit = chaos_submit  # type: ignore[method-assign,assignment]
        threading.Thread.start = chaos_start  # type: ignore[method-assign]


def uninstall() -> None:
    global _users, _originals
    with _lock:
        _users -= 1
        if _users == 0 and _originals is not None:
            ThreadPoolExecutor.submit, threading.Thread.start = _originals  # type: ignore[method-assign]
            _originals = None
