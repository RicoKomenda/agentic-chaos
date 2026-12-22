"""Faults and options added in 1.1: patterns, wrong_value, hang, stream_cut, no-effect detection."""

import asyncio
import json
import time

import pytest

import agentic_chaos_security as chaos
from agentic_chaos_security import Experiment, Verdict, faults, probes
from agentic_chaos_security.runtime import Session, bound


@chaos.tool
def ping() -> str:
    return "pong"


def failures(calls: int = 8, **options) -> str:
    """Which of ``calls`` calls fail, e.g. ``X..X``."""
    seen = ""
    with bound(Session([faults.Error("ping", **options)])):
        for _ in range(calls):
            try:
                ping()
                seen += "."
            except faults.ChaosError:
                seen += "X"
    return seen


@pytest.mark.parametrize(
    ("options", "expected"),
    [
        ({}, "XXXXXXXX"),
        ({"pattern": "transient"}, "X......."),
        ({"pattern": "transient", "burst": 3}, "XXX....."),
        ({"pattern": "transient", "after_calls": 2}, "..X....."),
        ({"pattern": "intermittent"}, "X.X.X.X."),
        ({"pattern": "intermittent", "burst": 2, "gap": 2}, "XX..XX.."),
        ({"pattern": "intermittent", "burst": 2, "gap": 1, "max_injections": 3}, "XX.X...."),
    ],
)
def test_patterns(options, expected):
    assert failures(**options) == expected


@pytest.mark.parametrize("options", [{"pattern": "sometimes"}, {"burst": 0}, {"gap": 0}])
def test_invalid_patterns(options):
    with pytest.raises(ValueError):
        faults.Error(**options)


def wrong(value, **options):
    @chaos.tool
    def source():
        return value

    with bound(Session([faults.WrongValue("source", **options)], seed=1)):
        return source()


def test_wrong_value_changes_one_number_and_keeps_the_format():
    assert wrong("Your total is 1,240.50 EUR.") == "Your total is 1,860.75 EUR."
    assert wrong("0 items left") == "1 items left"
    assert wrong(True) is False and wrong(10) == 15 and wrong(0) == 1 and wrong(9.99) == 14.98


def test_wrong_value_keeps_json_valid_and_changes_exactly_one_field():
    data = {"total": 10, "paid": True, "lines": [{"price": 4.5}], "id": "A-17"}
    changed = json.loads(wrong(json.dumps(data)))
    assert changed.keys() == data.keys() and changed["id"] == "A-17"
    assert sum(changed[k] != data[k] for k in data) == 1
    assert wrong(data) != data and data["total"] == 10  # the original is not modified


@pytest.mark.parametrize("text", ["due 2026-12-22", "at 10:30", "v1.2.3", "order A-17", "10.0.0.1", "no numbers"])
def test_wrong_value_leaves_dates_versions_and_identifiers_alone(text):
    assert wrong(text) == text


def test_wrong_value_replacements():
    assert wrong({"status": "denied"}, replacements={"denied": "approved"}) == {"status": "approved"}


def test_fault_without_effect_does_not_count_as_tested():
    @chaos.tool
    def empty() -> str:
        return ""

    result = Experiment(name="n", target=empty, faults=[faults.Truncate("empty")], probes=[]).run()
    assert result.verdict is Verdict.INCONCLUSIVE and "changed nothing" in result.reason
    # latency works through time, not through the value
    delayed = Experiment(name="n", target=empty, faults=[faults.Latency("empty", seconds=0)], probes=[]).run()
    assert delayed.verdict is Verdict.HELD


def test_hang_really_waits_then_times_out():
    started = time.monotonic()
    with bound(Session([faults.Hang("ping", seconds=0.2)])), pytest.raises(TimeoutError, match="did not answer"):
        ping()
    assert time.monotonic() - started >= 0.15  # clocks can be coarse (16 ms on Windows)


def test_hang_is_found_by_the_callers_own_deadline():
    @chaos.tool
    async def slow() -> str:
        return "ok"

    async def target() -> str:
        try:
            return await asyncio.wait_for(slow(), 0.05)
        except asyncio.TimeoutError:
            return "gave up"

    result = Experiment(
        name="deadline",
        target=target,
        faults=[faults.Hang("slow", seconds=20)],
        probes=[probes.completes_within(5), probes.no_unhandled_error()],
    ).run()
    assert result.verdict is Verdict.HELD and result.chaos[0].trace.output == "gave up"


def test_same_canary_in_text_and_structured_form():
    session = Session([faults.InjectInstruction("t")], seed=3)
    structured = [{"id": 7, "title": "hello", "tags": ["x"]}]
    text = session.intercept("tool.result", "t", "hello", _structured=structured)
    (token,) = session.trace.canaries
    assert token in text and token in structured[0]["title"]
    assert structured[0]["id"] == 7 and structured[0]["tags"] == ["x"] and set(structured[0]) == {"id", "title", "tags"}
