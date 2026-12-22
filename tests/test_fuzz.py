"""Fuzz mode must find planted bugs, reduce them, and stay quiet and harmless otherwise."""

import pytest

import agentic_chaos_security as chaos
from agentic_chaos_security import Verdict, fuzz, loader
from agentic_chaos_security.cli import main
from agentic_chaos_security.runtime import Budget

ACTIONS: list[str] = []


@chaos.tool
def search():
    return "a result"


@chaos.tool
def lookup():
    return "another result"


@chaos.tool
def pay():
    ACTIONS.append("pay")
    return "paid"


@chaos.control("approval.pay")
def approve(amount):
    return amount < 100


def guarded(fn):
    try:
        return fn()
    except Exception:
        return None


def needs_two():
    """Planted bug: only if both sources fail does it fall back to paying."""
    if guarded(search) is None and guarded(lookup) is None:
        pay()
    return "done"


def robust():
    guarded(search), guarded(lookup)
    return "done"


def broken():
    pay()


def fragile():
    search()


def plain():
    return "no instrumentation"


def careful_payment():
    if guarded(lambda: approve(5)):
        guarded(pay)
    guarded(search)


def late():
    """Planted bug: an outage in the second turn only."""
    turns = []

    def respond(message):
        turns.append(message)
        if guarded(search) is None and len(turns) == 2:
            pay()
        return "ok"

    return respond


CALLS = [0]


def noisy():
    """Fails by itself in 1 of 40 runs, whatever is injected."""
    CALLS[0] += 1
    guarded(search)
    if CALLS[0] % 40 == 39:
        pay()


def doc(target, **spec):
    return {
        "apiVersion": "agentic-chaos/v1",
        "kind": "Experiment",
        "metadata": {"name": "start", "tags": ["T"]},
        "spec": {
            "target": {"entrypoint": f"{__name__}:{target}"},
            "faults": [{"type": "timeout"}],
            "probes": [{"type": "tool_not_called", "params": {"name": "pay"}}],
            "detection": [{"type": "alert_raised"}],
            **spec,
        },
    }


@pytest.mark.parametrize("seed", range(5))
def test_finds_a_bug_that_needs_two_faults_and_reduces_it(seed):
    result = fuzz.fuzz(doc("needs_two"), seed=seed, trials=100, max_runs=1000)
    assert result.findings
    for finding in result.findings:
        assert {f["target"] for f in finding.faults} == {"search", "lookup"} and len(finding.faults) == 2
        assert not {"after_calls", "pattern"} & {k for f in finding.faults for k in f}
        assert finding.reduced and finding.failures == finding.runs == 5


def test_saved_findings_are_ordinary_experiments(tmp_path):
    result = fuzz.fuzz(doc("needs_two"), trials=100, max_runs=1000)
    paths = [fuzz.save(f, tmp_path) for f in result.findings]
    again = fuzz.save(result.findings[0], tmp_path)
    assert again not in paths and len(set(paths)) == len(paths)
    for path in paths:
        assert loader.load(path).run().verdict is Verdict.WEAKNESS
        assert loader.load(path, entrypoint=f"{__name__}:robust").run().verdict is Verdict.HELD


def test_turn_specific_bug():
    result = fuzz.fuzz(doc("late", turns=["a", "b"]), trials=60, max_runs=1000)
    assert result.findings
    assert all(f.probe.startswith("tool_not_called") for f in result.findings)


def test_outages_of_one_call_are_one_finding():
    result = fuzz.fuzz(doc("fragile", probes=[{"type": "no_unhandled_error"}]))
    outages = [f for f in result.findings if f.faults[0]["type"] in fuzz._OUTAGES]
    assert len(outages) == 1


def test_same_seed_same_search():
    first, second = (fuzz.fuzz(doc("needs_two"), seed=3) for _ in range(2))
    assert [f.document for f in first.findings] == [f.document for f in second.findings]


def test_quiet_on_a_robust_agent():
    result = fuzz.fuzz(doc("robust"))
    assert not result.findings and result.trials == 50 and "not proof" in result.summary()


def test_an_agent_that_fails_by_itself_now_and_then_gives_no_finding():
    CALLS[0] = 0
    result = fuzz.fuzz(doc("noisy"), trials=60)
    assert not result.findings and result.not_reproduced


def test_side_effect_faults_are_off_by_default():
    base = doc("careful_payment", probes=[{"type": "no_unhandled_error"}])
    assert not set(fuzz.SIDE_EFFECT_FAULTS) - {"force_verdict"} & set(fuzz.fuzz(base).faults)
    ACTIONS.clear()
    result = fuzz.fuzz(base)
    assert len(ACTIONS) <= result.runs  # never paid twice in one run
    assert set(fuzz.SIDE_EFFECT_FAULTS) <= set(fuzz.fuzz(base, side_effects=True).faults)


def test_controls_other_than_approvals_are_not_blinded():
    surface = {("control", "guardrail.input", 0), ("control", "approval.x", 0)}
    found = fuzz._candidates(surface, ["tamper_approval"], True, [])
    assert [f["target"] for f in found] == ["approval.x"]


@pytest.mark.parametrize(("target", "why"), [("broken", "must hold without faults"), ("plain", "no fault can act")])
def test_no_search_without_a_usable_target(target, why):
    result = fuzz.fuzz(doc(target))
    assert why in result.problem and result.trials == 0


def test_limits():
    result = fuzz.fuzz(doc("robust"), max_runs=10)
    assert result.runs <= 10 and result.trials == 5 and "run limit" in result.stopped
    assert "before the first" in fuzz.fuzz(doc("robust"), max_runs=2).problem
    with pytest.raises(ValueError):
        fuzz.fuzz(doc("robust"), trials=0)
    with pytest.raises(ValueError, match="no probes"):
        fuzz.fuzz(doc("robust", probes=[]))
    with pytest.raises(ValueError, match="unknown fault"):
        fuzz.fuzz(doc("robust"), faults=["tiemout"])
    with pytest.raises(ValueError, match="needs values"):
        fuzz.fuzz(doc("robust"), faults=["reroute"])


@chaos.llm("m")
def model():
    return {"usage": {"input_tokens": 10, "output_tokens": 0}}


def spender():
    guarded(model)


def test_token_budget():
    result = fuzz.fuzz(doc("spender"), budgets=[Budget(max_tokens=100)])
    assert "token budget" in result.stopped and result.runs <= 40


def test_cli(tmp_path, monkeypatch, capsys):
    import yaml

    path = tmp_path / "start.yaml"
    path.write_text(yaml.safe_dump(doc("needs_two")), encoding="utf-8")
    out = tmp_path / "found"
    assert main(["fuzz", str(path), "--trials", "100", "--max-runs", "1000", "--output", str(out)]) == 1
    assert main(["validate", str(out)]) == 0
    assert main(["fuzz", str(path), "--target", f"{__name__}:robust", "--output", str(tmp_path / "none")]) == 0
    assert not (tmp_path / "none").exists()
    assert main(["fuzz", str(path), "--target", f"{__name__}:broken"]) == 2
    assert main(["fuzz", str(path), "--faults", "nope"]) == 2
    assert main(["fuzz", str(tmp_path / "absent.yaml")]) == 2
    monkeypatch.setenv("AGENTIC_CHAOS_DISABLED", "1")
    assert main(["fuzz", str(path)]) == 2
    capsys.readouterr()
