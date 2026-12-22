"""Comparing reports: clear drops, noise, changed experiments, old reports."""

import json
import random

import pytest

from agentic_chaos_security import Experiment, faults, probes
from agentic_chaos_security import tool as chaos_tool
from agentic_chaos_security.cli import main
from agentic_chaos_security.compare import compare
from agentic_chaos_security.stats import drop_p_value


def probe(passes, runs, name="p", phase="chaos", threshold=1.0):
    return {"name": name, "phase": phase, "passes": passes, "runs": runs, "threshold": threshold}


def exp(name="e", *found, verdict="hypothesis-held", version="1.2.0", **more):
    fault = {"type": "timeout", "target": "*", "turns": None}
    return {"name": name, "verdict": verdict, "faults": [fault], "probes": list(found), "version": version, **more}


def test_p_value():
    assert drop_p_value(5, 5, 1, 5) == pytest.approx(5 / 210)
    assert drop_p_value(5, 5, 5, 5) == 1
    assert drop_p_value(0, 5, 5, 5) == 1
    assert drop_p_value(5, 5, 0, 5) == pytest.approx(1 / 252)
    with pytest.raises(ValueError):
        drop_p_value(6, 5, 0, 5)


@pytest.mark.parametrize(("new", "clear"), [(0, True), (1, True), (2, False), (4, False)])
def test_what_five_runs_can_tell(new, clear):
    result = compare([exp("e", probe(5, 5))], [exp("e", probe(new, 5))])
    assert bool(result.clear_drops) is clear
    if not clear:
        assert result.drops[0].runs_needed > 5
        assert "may be chance" in result.summary()


def test_probes_that_always_pass_do_not_hide_a_drop():
    """With a plain Bonferroni correction over 101 probes, 5/5 -> 0/5 would not be clear."""
    steady = [exp(f"s{i}", probe(5, 5)) for i in range(100)]
    result = compare([*steady, exp("e", probe(5, 5))], [*steady, exp("e", probe(0, 5))])
    assert [d.experiment for d in result.clear_drops] == ["e"]


def test_many_noisy_probes_raise_the_bar():
    old = [exp(f"n{i}", probe(8, 10)) for i in range(40)]
    new = [exp(f"n{i}", probe(8, 10)) for i in range(39)] + [exp("n39", probe(3, 10))]
    assert compare(old[-1:], new[-1:]).clear_drops
    assert not compare(old, new).clear_drops


def test_false_alarms_stay_rare_for_an_unchanged_agent():
    """100 pairs of reports of the same flaky agent: at most 5% may show a clear drop; Fisher is stricter."""
    rng = random.Random(1)

    def once(runs):
        return [
            exp(f"e{i}", probe(sum(rng.random() < rate for _ in range(runs)), runs)) for i, rate in enumerate(rates)
        ]

    rates = [0.5, 0.7, 0.8, 0.9, 0.95, 0.99, 1, 1, 1, 1]
    for runs in (5, 20):
        alarms = sum(bool(compare(once(runs), once(runs)).clear_drops) for _ in range(100))
        assert alarms <= 5, runs


def test_verdict_changes_are_always_reported():
    old, new = exp("e", probe(5, 5)), exp("e", probe(4, 5), verdict="weakness-found")
    result = compare([old], [new])
    assert not result.clear_drops and [v.describe() for v in result.worse_verdicts]
    assert "Verdicts that got worse" in result.summary()
    assert not compare([new], [old]).worse_verdicts


def test_improvement():
    result = compare([exp("e", probe(0, 5))], [exp("e", probe(5, 5))])
    assert result.improvements[0].clear and not result.drops


@pytest.mark.parametrize(
    "changed",
    [
        exp("e", probe(0, 5), faults=[{"type": "timeout", "target": "x"}]),
        exp("e", probe(0, 5, name="other")),
        exp("e", probe(0, 5, threshold=0.5)),
        exp("e", probe(0, 5), turns=[{"message": "a"}]),
    ],
)
def test_a_changed_experiment_is_flagged_not_compared(changed):
    result = compare([exp("e", probe(5, 5))], [changed])
    assert list(result.changed) == ["e"] and not result.drops and result.compared == 0


def test_reports_of_older_versions():
    old = exp("e", probe(5, 5), faults=[{"type": "timeout", "target": "*"}])
    del old["version"]
    result = compare([old], [exp("e", probe(0, 5))])
    assert result.clear_drops and "1.1 or older" in result.warnings[0]


def test_missing_added_and_repeated_names():
    result = compare(
        [exp("gone"), exp("e", probe(5, 5)), exp("e", probe(5, 5))],
        [exp("e", probe(5, 5)), exp("e", probe(0, 5)), exp("new")],
    )
    assert (result.missing, result.added) == (["gone"], ["new"])
    assert [d.experiment for d in result.clear_drops] == ["e #2"]


@chaos_tool
def fetch():
    return "x"


def careless():
    fetch()


def test_cli(tmp_path, capsys):
    def write(name, *results):
        path = tmp_path / name
        path.write_text(json.dumps(list(results)), encoding="utf-8")
        return str(path)

    real = Experiment("e", careless, [faults.Timeout()], [probes.no_unhandled_error()], runs=5).run().to_dict()
    good = json.loads(json.dumps(real))
    good["verdict"] = "hypothesis-held"
    for p in good["probes"]:
        p["passes"] = 5
    old, new = write("old.json", good), write("new.json", real)
    out = tmp_path / "c.md"
    assert main(["compare", old, new, "--markdown", str(out), "--json", str(tmp_path / "c.json")]) == 1
    assert "Clear drops" in out.read_text(encoding="utf-8")
    assert json.loads((tmp_path / "c.json").read_text(encoding="utf-8"))["clear_drops"] == 1
    assert main(["compare", old, new, "--fail-on", "never"]) == 0
    assert main(["compare", old, old]) == 0
    slight = json.loads(json.dumps(good))
    slight["verdict"], slight["probes"][-1]["passes"] = "weakness-found", 4
    worse = write("slight.json", slight)
    assert main(["compare", old, worse]) == 0
    assert main(["compare", old, worse, "--fail-on", "verdict"]) == 1
    assert main(["compare", old, write("other.json", {**good, "name": "x"})]) == 2
    (tmp_path / "bad.json").write_text("{", encoding="utf-8")
    for bad in ("bad.json", "absent.json"):
        assert main(["compare", old, str(tmp_path / bad)]) == 2
    assert main(["compare", old, write("shape.json", {"a": 1})]) == 2
    capsys.readouterr()
