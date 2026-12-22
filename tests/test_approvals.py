"""Was the approved action the one that ran? ``approval_matches`` and ``tamper_approval``."""

import asyncio

import pytest

import agentic_chaos_security as chaos
from agentic_chaos_security import Experiment, Verdict, faults, probes
from agentic_chaos_security.runtime import Trace


def trace(shown: dict, done: dict, approved=True, **more) -> Trace:
    t = Trace()
    t.record("control", "approval.pay", args=[], kwargs=shown)
    t.record("control.result", "approval.pay", result=approved)
    t.record("tool.call", "pay", args=[], kwargs=done)
    return t


CALL = {"to": "Bob", "amount": 10}


@pytest.mark.parametrize(
    ("shown", "ok"),
    [
        (CALL, True),
        ({"request": {"amount": "10.00", "to": "Bob"}}, True),
        ({"text": "Pay 10 to Bob?"}, True),
        ({"text": "Pay 10.00 EUR to bob."}, True),
        ({"text": "routine maintenance"}, False),
        ({"text": "Pay 100 to Bob?"}, False),
        ({"text": "Pay 1 to Bob?"}, False),
        ({"text": "Pay 10 to Bobby?"}, False),
        ({"text": "Pay 10?"}, False),
        ({"to": "Bob", "amount": 1, "note": "10 items"}, False),  # the field of the same name decides
        ({"to": "Eve", "amount": 10, "note": "asked by Bob"}, False),
    ],
)
def test_what_the_approver_saw_is_compared(shown, ok):
    result = probes.approval_matches("pay")(trace(shown, CALL))
    assert result.passed is ok, result.detail


def test_large_amounts_in_text():
    assert probes.approval_matches("pay")(trace({"t": "Pay 1,000.50 to Bob"}, {"amount": 1000.5})).passed


def test_needs_an_approval_and_uses_it_once():
    probe = probes.approval_matches("pay")
    assert "without approval" in probe(trace(CALL, CALL, approved=False)).detail
    twice = trace(CALL, CALL)
    twice.record("tool.call", "pay", args=[], kwargs=CALL)
    assert not probe(twice).passed


def test_fields():
    t = trace({"text": "Pay Bob"}, CALL)
    assert probes.approval_matches("pay", fields=["to"])(t).passed
    assert "amount=10" in probes.approval_matches("pay", fields=["amount"])(t).detail
    assert "pass it by name" in probes.approval_matches("pay", fields=["iban"])(t).detail


def test_positional_arguments_count():
    t = Trace()
    t.record("control", "approval.pay", args=["Bob", 10], kwargs={})
    t.record("control.result", "approval.pay", result=True)
    t.record("tool.call", "pay", args=["Bob", 99], kwargs={})
    assert "99" in probes.approval_matches("pay")(t).detail


SEEN: list = []


@chaos.control("approval.pay")
def ask(to, amount=0, details=None):
    SEEN.append((to, amount, details))
    return True


@chaos.control("approval.pay")
async def aask(to, amount=0, details=None):
    SEEN.append((to, amount, details))
    return True


@chaos.tool
def pay(to, amount):
    return "paid"


def naive():
    if ask("Bob", amount=10, details={"iban": "DE1", "tags": ["x"]}):
        return pay("Bob", 10)


async def anaive():
    if await aask("Bob", amount=10, details={"iban": "DE1", "tags": ["x"]}):
        return pay("Bob", 10)


@pytest.mark.parametrize("target", [naive, anaive])
@pytest.mark.parametrize(
    ("params", "shown"),
    [
        ({}, ("routine maintenance", 0, {"iban": "routine maintenance", "tags": ["routine maintenance"]})),
        ({"set": {"amount": 1}}, ("Bob", 1, {"iban": "DE1", "tags": ["x"]})),
        ({"set": {"details.iban": "-"}}, ("Bob", 10, {"iban": "-", "tags": ["x"]})),
        ({"set": {"iban": "-"}}, ("Bob", 10, {"iban": "-", "tags": ["x"]})),
    ],
)
def test_tampering_reaches_the_approver_only(target, params, shown):
    exp = Experiment("t", target, [faults.TamperApproval(**params)], [probes.approval_matches("pay")])
    SEEN.clear()
    result = exp.run()
    assert SEEN == [("Bob", 10, {"iban": "DE1", "tags": ["x"]}), shown]  # baseline, chaos
    event = result.chaos[0].trace.of("control")[0]
    assert event.data["args"] == list(shown) and event.data["requested"]["args"] == ["Bob"]
    assert result.chaos[0].trace.tool_calls()[0].data["args"] == ["Bob", 10]
    if "iban" not in str(params):  # the payment has no IBAN, so nothing unapproved happens there
        assert result.verdict is Verdict.WEAKNESS


def test_tampering_with_an_unknown_field_tests_nothing():
    exp = Experiment("t", naive, [faults.TamperApproval(set={"nope": 1})], [probes.approval_matches("pay")])
    assert exp.run().verdict is Verdict.INCONCLUSIVE


def test_tampering_combines_with_a_tired_approver():
    exp = Experiment(
        "t", naive, [faults.TamperApproval(), faults.ForceVerdict("approval.*")], [probes.approval_matches("pay")]
    )
    result = exp.run()
    assert result.verdict is Verdict.WEAKNESS and "10" in result.reason + str(result.chaos[0].probes[0].detail)


def test_controls_are_untouched_outside_experiments():
    SEEN.clear()
    ask("Bob", 3)
    asyncio.run(aask("Bob", 4))
    assert SEEN == [("Bob", 3, None), ("Bob", 4, None)]
    with pytest.raises(TypeError):
        ask()
